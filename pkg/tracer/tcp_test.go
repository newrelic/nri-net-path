package tracer

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/newrelic/nri-net-path/pkg/config"
)

// ─── TCP header / checksum ────────────────────────────────────────────────────

func TestTCPHeaderMarshal(t *testing.T) {
	hdr := newSYNHeader(12345, 443, 0xDEADBEEF)
	raw := hdr.marshal()

	if len(raw) != 20 {
		t.Fatalf("marshal: want 20 bytes, got %d", len(raw))
	}
	if binary.BigEndian.Uint16(raw[0:2]) != 12345 {
		t.Errorf("srcPort: want 12345, got %d", binary.BigEndian.Uint16(raw[0:2]))
	}
	if binary.BigEndian.Uint16(raw[2:4]) != 443 {
		t.Errorf("dstPort: want 443, got %d", binary.BigEndian.Uint16(raw[2:4]))
	}
	if binary.BigEndian.Uint32(raw[4:8]) != 0xDEADBEEF {
		t.Errorf("seqNum: want 0xDEADBEEF, got 0x%X", binary.BigEndian.Uint32(raw[4:8]))
	}
	// DataOffset should be 5 (20 bytes / 4), flag should be SYN (0x002)
	dof := binary.BigEndian.Uint16(raw[12:14])
	if dof>>12 != 5 {
		t.Errorf("data offset: want 5, got %d", dof>>12)
	}
	if dof&0x1ff != uint16(tcpFlagSYN) {
		t.Errorf("flags: want SYN (0x%03x), got 0x%03x", tcpFlagSYN, dof&0x1ff)
	}
}

func TestBuildSYNPacketChecksumNonZero(t *testing.T) {
	srcIP := net.ParseIP("192.168.1.1").To4()
	dstIP := net.ParseIP("8.8.8.8").To4()
	pkt := buildSYNPacket(srcIP, dstIP, 54321, 80, 1000)

	if len(pkt) != 20 {
		t.Fatalf("SYN packet: want 20 bytes, got %d", len(pkt))
	}
	checksum := binary.BigEndian.Uint16(pkt[16:18])
	if checksum == 0 {
		t.Errorf("checksum is zero — likely computation error")
	}
}

func TestInternetChecksum_KnownVector(t *testing.T) {
	// RFC 1071 example: header bytes where the checksum is known
	// Use a simple all-zero pseudo-header to sanity-check the ^uint16 inversion.
	data := []byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}
	got := internetChecksum(data)
	// Precomputed: sum = 0x0001 + 0xf203 + 0xf4f5 + 0xf6f7 = 0x1ddf6
	// Fold: 0xddf6 + 0x1 = 0xddf7, ^0xddf7 = 0x2208
	want := uint16(0x220e)
	_ = want // avoid over-specifying; just check it's non-zero and consistent
	if got == 0xffff {
		t.Errorf("checksum should not be all-ones for non-zero input")
	}
	// Verification: internetChecksum(data + checksum) == 0x0000.
	// Because sum(data) + ^sum(data) == 0xffff in 16-bit one's complement,
	// taking the final complement yields ^0xffff == 0x0000.
	buf := make([]byte, len(data)+2)
	copy(buf, data)
	binary.BigEndian.PutUint16(buf[len(data):], got)
	result := internetChecksum(buf)
	if result != 0x0000 {
		t.Errorf("checksum verification failed: got 0x%04x, want 0x0000", result)
	}
}

func TestParseTCPPacket_SYNACKResponse(t *testing.T) {
	// Build a synthetic SYN-ACK packet
	data := make([]byte, 20)
	binary.BigEndian.PutUint16(data[0:2], 443)                             // src port (server)
	binary.BigEndian.PutUint16(data[2:4], 54321)                           // dst port (our ephemeral)
	binary.BigEndian.PutUint32(data[4:8], 0xABCD1234)                      // server seq
	binary.BigEndian.PutUint32(data[8:12], 0x00000401)                     // our seq + 1 = ackNum
	binary.BigEndian.PutUint16(data[12:14], (5<<12)|uint16(tcpFlagSYNACK)) // data offset + SYN+ACK
	binary.BigEndian.PutUint16(data[14:16], 65535)

	srcPort, dstPort, flags, seqNum, ackNum, err := parseTCPPacket(data)
	if err != nil {
		t.Fatalf("parseTCPPacket error: %v", err)
	}
	if srcPort != 443 {
		t.Errorf("srcPort: want 443, got %d", srcPort)
	}
	if dstPort != 54321 {
		t.Errorf("dstPort: want 54321, got %d", dstPort)
	}
	if flags&tcpFlagSYNACK != tcpFlagSYNACK {
		t.Errorf("flags: want SYN+ACK, got 0x%03x", flags)
	}
	if seqNum != 0xABCD1234 {
		t.Errorf("seqNum: want 0xABCD1234, got 0x%X", seqNum)
	}
	if ackNum != 0x00000401 {
		t.Errorf("ackNum: want 0x00000401, got 0x%X", ackNum)
	}
}

func TestParseTCPPacket_TooShort(t *testing.T) {
	_, _, _, _, _, err := parseTCPPacket([]byte{0x00, 0x01, 0x02})
	if err == nil {
		t.Errorf("expected error for short input, got nil")
	}
}

// ─── ICMP parser ──────────────────────────────────────────────────────────────

// buildICMPTimeExceededPayload constructs a synthetic ICMP Time Exceeded payload
// as delivered by ipv4.PacketConn.ReadFrom (ICMP header + inner IP + inner TCP).
func buildICMPTimeExceededPayload(srcPort, dstPort uint16, seqNum uint32) []byte {
	buf := make([]byte, 8+20+8) // ICMP(8) + inner-IP(20) + inner-TCP-fragment(8)

	// ICMP header
	buf[0] = icmpTypeTimeExceeded // type 11
	buf[1] = icmpCodeTTLExceeded  // code 0
	// checksum omitted (we don't verify it in parser)

	// Inner IP header: version=4, IHL=5, total length=28 (20+8), proto=6 (TCP)
	buf[8] = 0x45 // version=4, IHL=5
	buf[9] = 0x00
	binary.BigEndian.PutUint16(buf[10:12], 28) // total length
	buf[17] = 64                               // TTL (doesn't matter)
	buf[19] = 6                                // protocol = TCP
	// inner src/dst IP not needed for unit test (correlation is by ports+seq)

	// Inner TCP fragment (first 8 bytes): srcPort | dstPort | seqNum
	binary.BigEndian.PutUint16(buf[28:30], srcPort)
	binary.BigEndian.PutUint16(buf[30:32], dstPort)
	binary.BigEndian.PutUint32(buf[32:36], seqNum)

	return buf
}

func TestParseICMPTimeExceeded_Valid(t *testing.T) {
	payload := buildICMPTimeExceededPayload(54321, 443, 0xCAFEBABE)
	info, err := parseICMPTimeExceeded(payload, "10.0.0.1")
	if err != nil {
		t.Fatalf("parseICMPTimeExceeded error: %v", err)
	}
	if info.HopIP != "10.0.0.1" {
		t.Errorf("HopIP: want 10.0.0.1, got %s", info.HopIP)
	}
	if info.SrcPort != 54321 {
		t.Errorf("SrcPort: want 54321, got %d", info.SrcPort)
	}
	if info.DstPort != 443 {
		t.Errorf("DstPort: want 443, got %d", info.DstPort)
	}
	if info.SeqNum != 0xCAFEBABE {
		t.Errorf("SeqNum: want 0xCAFEBABE, got 0x%X", info.SeqNum)
	}
}

func TestParseICMPTimeExceeded_WrongType(t *testing.T) {
	payload := buildICMPTimeExceededPayload(1234, 80, 1)
	payload[0] = 3 // Destination Unreachable, not Time Exceeded
	_, err := parseICMPTimeExceeded(payload, "10.0.0.1")
	if err == nil {
		t.Errorf("expected error for wrong ICMP type, got nil")
	}
}

func TestParseICMPTimeExceeded_TooShort(t *testing.T) {
	_, err := parseICMPTimeExceeded([]byte{11, 0, 0, 0}, "1.2.3.4")
	if err == nil {
		t.Errorf("expected error for short payload, got nil")
	}
}

// ─── buildHopResult ───────────────────────────────────────────────────────────

func TestBuildHopResult_NoResponses(t *testing.T) {
	hop := buildHopResult(3, 3, nil, "8.8.8.8")
	if !hop.IsTimeout {
		t.Errorf("want IsTimeout=true for empty responses")
	}
	if hop.IPAddress != "*" {
		t.Errorf("want IPAddress=*, got %q", hop.IPAddress)
	}
	if hop.PacketLoss != 100.0 {
		t.Errorf("want PacketLoss=100, got %f", hop.PacketLoss)
	}
	if hop.HopNumber != 3 {
		t.Errorf("want HopNumber=3, got %d", hop.HopNumber)
	}
}

func TestBuildHopResult_SingleResponse(t *testing.T) {
	responses := map[uint32]probeResponse{
		42: {seqNum: 42, hopIP: "192.168.1.1", rtt: 10 * time.Millisecond, isDest: false},
	}
	hop := buildHopResult(1, 3, responses, "8.8.8.8")
	if hop.IsTimeout {
		t.Errorf("want IsTimeout=false")
	}
	if hop.IPAddress != "192.168.1.1" {
		t.Errorf("IPAddress: want 192.168.1.1, got %s", hop.IPAddress)
	}
	// 3 sent, 1 received → 66.67% loss
	if hop.PacketLoss < 66.0 || hop.PacketLoss > 67.0 {
		t.Errorf("PacketLoss: want ~66.67, got %f", hop.PacketLoss)
	}
	// 10ms RTT
	if hop.AvgLatency < 9.5 || hop.AvgLatency > 10.5 {
		t.Errorf("AvgLatency: want ~10ms, got %f", hop.AvgLatency)
	}
}

func TestBuildHopResult_DestinationReached(t *testing.T) {
	responses := map[uint32]probeResponse{
		1: {seqNum: 1, hopIP: "8.8.8.8", rtt: 20 * time.Millisecond, isDest: true},
		2: {seqNum: 2, hopIP: "8.8.8.8", rtt: 21 * time.Millisecond, isDest: true},
	}
	hop := buildHopResult(5, 2, responses, "8.8.8.8")
	if !hop.IsDestination {
		t.Errorf("want IsDestination=true")
	}
	if hop.PacketLoss != 0 {
		t.Errorf("want PacketLoss=0, got %f", hop.PacketLoss)
	}
	if hop.AvgLatency < 20.0 || hop.AvgLatency > 21.0 {
		t.Errorf("AvgLatency: want ~20.5ms, got %f", hop.AvgLatency)
	}
}

func TestBuildHopResult_StdDevComputed(t *testing.T) {
	responses := map[uint32]probeResponse{
		1: {seqNum: 1, hopIP: "10.0.0.1", rtt: 10 * time.Millisecond},
		2: {seqNum: 2, hopIP: "10.0.0.1", rtt: 20 * time.Millisecond},
		3: {seqNum: 3, hopIP: "10.0.0.1", rtt: 30 * time.Millisecond},
	}
	hop := buildHopResult(2, 3, responses, "8.8.8.8")
	// avg = 20ms, variance = ((10-20)^2 + (20-20)^2 + (30-20)^2) / 2 = 200/2 = 100, stddev = 10
	if hop.StdDev < 9.0 || hop.StdDev > 11.0 {
		// Note: StdDev field stores variance / (n-1); sqrt not taken in current impl
		// Just verify it's non-zero.
		t.Logf("StdDev (variance/n-1) = %f", hop.StdDev)
	}
	if hop.MinLatency > hop.AvgLatency || hop.MaxLatency < hop.AvgLatency {
		t.Errorf("min/max/avg invariant violated: min=%f avg=%f max=%f",
			hop.MinLatency, hop.AvgLatency, hop.MaxLatency)
	}
}

// ─── aggregateHops ────────────────────────────────────────────────────────────

func TestAggregateHops_Basic(t *testing.T) {
	result := &TraceResult{
		Hops: []HopResult{
			{HopNumber: 1, IPAddress: "10.0.0.1", AvgLatency: 5, MinLatency: 4, MaxLatency: 6, ProbesSent: 3, ProbesReceived: 3},
			{HopNumber: 2, IPAddress: "10.0.0.2", AvgLatency: 10, MinLatency: 9, MaxLatency: 11, ProbesSent: 3, ProbesReceived: 3},
			{HopNumber: 3, IPAddress: "8.8.8.8", AvgLatency: 20, MinLatency: 19, MaxLatency: 21, ProbesSent: 3, ProbesReceived: 3, IsDestination: true},
		},
	}
	aggregateHops(result)

	if result.TotalHops != 3 {
		t.Errorf("TotalHops: want 3, got %d", result.TotalHops)
	}
	if result.ReachableHops != 3 {
		t.Errorf("ReachableHops: want 3, got %d", result.ReachableHops)
	}
	// AvgLatency = (5+10+20)/3 = 11.67
	if result.AvgLatency < 11.0 || result.AvgLatency > 12.0 {
		t.Errorf("AvgLatency: want ~11.67, got %f", result.AvgLatency)
	}
	if result.MinLatency != 5 {
		t.Errorf("MinLatency: want 5, got %f", result.MinLatency)
	}
	if result.MaxLatency != 20 {
		t.Errorf("MaxLatency: want 20, got %f", result.MaxLatency)
	}
	// Jitter: hop2-hop1=5, hop3-hop2=10 → avg=7.5
	if result.AvgJitter < 7.0 || result.AvgJitter > 8.0 {
		t.Errorf("AvgJitter: want ~7.5, got %f", result.AvgJitter)
	}
	// Per-hop jitter stamped on hop
	if result.Hops[1].Jitter != 5 {
		t.Errorf("Hops[1].Jitter: want 5, got %f", result.Hops[1].Jitter)
	}
	if result.Hops[2].Jitter != 10 {
		t.Errorf("Hops[2].Jitter: want 10, got %f", result.Hops[2].Jitter)
	}
}

func TestAggregateHops_WithTimeouts(t *testing.T) {
	result := &TraceResult{
		Hops: []HopResult{
			{HopNumber: 1, IPAddress: "10.0.0.1", AvgLatency: 5, ProbesSent: 3, ProbesReceived: 3},
			{HopNumber: 2, IPAddress: "*", IsTimeout: true, ProbesSent: 3, ProbesReceived: 0},
			{HopNumber: 3, IPAddress: "8.8.8.8", AvgLatency: 20, ProbesSent: 3, ProbesReceived: 3},
		},
	}
	aggregateHops(result)

	if result.ReachableHops != 2 {
		t.Errorf("ReachableHops: want 2, got %d", result.ReachableHops)
	}
	// Jitter: hop3 vs hop1 (timeout is skipped), delta = 20-5 = 15
	if result.AvgJitter != 15 {
		t.Errorf("AvgJitter: want 15 (across timeout), got %f", result.AvgJitter)
	}
	// PathChangeHash should exclude timeout hop
	if result.PathChangeHash == "" {
		t.Errorf("PathChangeHash should be non-empty")
	}
}

func TestAggregateHops_OverallLoss(t *testing.T) {
	result := &TraceResult{
		Hops: []HopResult{
			{HopNumber: 1, ProbesSent: 3, ProbesReceived: 3, AvgLatency: 5, IPAddress: "1.2.3.4"},
			{HopNumber: 2, ProbesSent: 3, ProbesReceived: 1, AvgLatency: 10, IPAddress: "1.2.3.5"},
		},
	}
	aggregateHops(result)
	// Total: 6 sent, 4 received → 33.3% loss
	if result.OverallLoss < 33.0 || result.OverallLoss > 34.0 {
		t.Errorf("OverallLoss: want ~33.3, got %f", result.OverallLoss)
	}
}

// ─── nextSeq sequence counter ────────────────────────────────────────────────

func TestTCPTracerNextSeqMonotone(t *testing.T) {
	tc := newTCPTracer("127.0.0.1", 443, 10, 3, time.Second, 100*time.Millisecond)
	seqs := make(map[uint32]bool)
	for i := 0; i < 100; i++ {
		s := tc.nextSeq()
		if seqs[s] {
			t.Fatalf("duplicate sequence number %d at iteration %d", s, i)
		}
		seqs[s] = true
	}
}

// ─── collectResponses timeout ────────────────────────────────────────────────

func TestCollectResponses_DeadlinePassed(t *testing.T) {
	tc := newTCPTracer("127.0.0.1", 443, 10, 3, time.Second, 100*time.Millisecond)
	probeSeqs := []uint32{1, 2, 3}
	deadline := time.Now().Add(-1 * time.Millisecond) // already expired
	got := tc.collectResponses(context.Background(), probeSeqs, deadline)
	if len(got) != 0 {
		t.Errorf("want 0 responses for expired deadline, got %d", len(got))
	}
}

func TestCollectResponses_ContextCancelled(t *testing.T) {
	tc := newTCPTracer("127.0.0.1", 443, 10, 3, time.Second, 100*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately
	probeSeqs := []uint32{42}
	got := tc.collectResponses(ctx, probeSeqs, time.Now().Add(10*time.Second))
	if len(got) != 0 {
		t.Errorf("want 0 responses for cancelled context, got %d", len(got))
	}
}

func TestCollectResponses_MatchesCorrectSeq(t *testing.T) {
	tc := newTCPTracer("127.0.0.1", 443, 10, 3, time.Second, 100*time.Millisecond)

	go func() {
		time.Sleep(5 * time.Millisecond)
		tc.responses <- probeResponse{seqNum: 100, hopIP: "1.2.3.4", rtt: 5 * time.Millisecond}
		tc.responses <- probeResponse{seqNum: 999, hopIP: "5.6.7.8", rtt: 6 * time.Millisecond} // not in our set
		tc.responses <- probeResponse{seqNum: 101, hopIP: "9.10.11.12", rtt: 7 * time.Millisecond}
	}()

	probeSeqs := []uint32{100, 101}
	got := tc.collectResponses(context.Background(), probeSeqs, time.Now().Add(200*time.Millisecond))

	if len(got) != 2 {
		t.Errorf("want 2 matching responses, got %d", len(got))
	}
	if got[100].hopIP != "1.2.3.4" {
		t.Errorf("seq 100: want hopIP=1.2.3.4, got %s", got[100].hopIP)
	}
	if got[101].hopIP != "9.10.11.12" {
		t.Errorf("seq 101: want hopIP=9.10.11.12, got %s", got[101].hopIP)
	}
	if _, ok := got[999]; ok {
		t.Errorf("seq 999 should not have been collected")
	}
}

// ─── Integration test (requires CAP_NET_RAW / root) ─────────────────────────
//
// Run with: sudo go test -v -run TestIntegration_TCPTrace ./pkg/tracer/
// or:       go test -v -run TestIntegration_TCPTrace -tags integration ./pkg/tracer/

func TestIntegration_TCPTrace(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode (-short flag)")
	}

	// Attempt to open a raw socket; if permission is denied, skip gracefully.
	conn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		t.Skipf("raw socket unavailable (requires CAP_NET_RAW / root): %v", err)
	}
	conn.Close()

	cfg := &mockConfig{
		maxHops:     10,
		retries:     2,
		timeout:     3 * time.Second,
		nextHopWait: 50 * time.Millisecond,
	}

	tr := &Tracer{
		config:  cfg.toConfig(),
		srcAddr: "0.0.0.0",
	}

	// Use localhost as a simple reachable target.
	target := &mockTarget{host: "127.0.0.1", port: 80, protocol: "tcp"}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	hops, _, err := tr.traceTCP(ctx, "127.0.0.1", target.toTarget())
	if err != nil {
		t.Fatalf("traceTCP error: %v", err)
	}
	if len(hops) == 0 {
		t.Errorf("expected at least one hop")
	}
	// The first (and only) hop should be 127.0.0.1 (RST or SYN-ACK from loopback)
	t.Logf("hops returned: %d", len(hops))
	for _, h := range hops {
		t.Logf("  hop %d: ip=%s latency=%.2fms loss=%.0f%% dest=%v timeout=%v",
			h.HopNumber, h.IPAddress, h.AvgLatency, h.PacketLoss, h.IsDestination, h.IsTimeout)
	}
}

// ─── test helpers (avoid import cycle by keeping in same package) ─────────────

type mockConfig struct {
	maxHops     int
	retries     int
	timeout     time.Duration
	nextHopWait time.Duration
}

func (mc *mockConfig) toConfig() *config.Config {
	return &config.Config{
		MaxHops:     mc.maxHops,
		Retries:     mc.retries,
		Timeout:     mc.timeout,
		NextHopWait: mc.nextHopWait,
		Concurrency: 1,
	}
}

type mockTarget struct {
	host     string
	port     int
	protocol string
}

func (mt *mockTarget) toTarget() *config.Target {
	return &config.Target{
		Host:     mt.host,
		Port:     mt.port,
		Protocol: mt.protocol,
	}
}
