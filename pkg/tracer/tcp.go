// Package tracer provides TCP SYN traceroute functionality.
// This file implements a native TCP SYN traceroute engine that bypasses go-mtr,
// which has a no-op TCP probe path. It sends raw TCP SYN packets with incrementing
// TTL values and listens for ICMP Time Exceeded responses (intermediate hops) and
// TCP SYN-ACK/RST responses (destination reached).
//
// # Privilege requirement
//
// Raw sockets require CAP_NET_RAW on Linux or root on macOS:
//
//	sudo setcap cap_net_raw=+ep /path/to/binary   # Linux
//	sudo ./binary                                  # macOS
//
// # Known side-effect
//
// When the destination replies with SYN-ACK, the host kernel may emit a RST
// (because no socket is bound to the ephemeral source port). This does not
// affect measurement accuracy — the RTT is recorded on SYN-ACK receipt — but
// the RST will appear in the destination's connection logs.
package tracer

import (
	"context"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/newrelic/nri-net-path/pkg/config"
)

// probeResponse carries a correlated response from the ICMP or TCP listener goroutine.
type probeResponse struct {
	seqNum uint32
	hopIP  string
	rtt    time.Duration
	isDest bool // true = destination replied (TCP SYN-ACK or RST)
}

// pendingProbe tracks an in-flight probe for latency correlation.
type pendingProbe struct {
	ttl    uint8
	sentAt time.Time
}

// tcpTracer holds all state for a single TCP SYN traceroute run.
type tcpTracer struct {
	srcAddr    string
	srcPort    uint16
	dstPort    uint16
	maxHops    int
	retries    int
	timeout    time.Duration
	hopWait    time.Duration
	responses  chan probeResponse
	pending    sync.Map // key: uint32 seqNum → pendingProbe value
	seqBase    uint32
	seqCounter uint64
}

// newTCPTracer creates a tcpTracer with a random ephemeral source port and
// a random base sequence number so concurrent traces do not collide.
func newTCPTracer(srcAddr string, dstPort uint16, maxHops, retries int, timeout, hopWait time.Duration) *tcpTracer {
	return &tcpTracer{
		srcAddr:   srcAddr,
		srcPort:   uint16(32768 + rand.Intn(28767)), // random ephemeral port [32768, 61535)
		dstPort:   dstPort,
		maxHops:   maxHops,
		retries:   retries,
		timeout:   timeout,
		hopWait:   hopWait,
		responses: make(chan probeResponse, 512),
		seqBase:   rand.Uint32(),
	}
}

// nextSeq returns a monotonically increasing sequence number unique to this trace.
func (tc *tcpTracer) nextSeq() uint32 {
	n := atomic.AddUint64(&tc.seqCounter, 1)
	return tc.seqBase + uint32(n)
}

// traceTCP performs a TCP SYN traceroute to targetIP and returns the per-hop
// results, whether the target was reachable, and any fatal error.
//
// It is a method on *Tracer so it has access to the global configuration.
func (tr *Tracer) traceTCP(ctx context.Context, targetIP string, target *config.Target) ([]HopResult, bool, error) {
	maxHops := tr.config.GetEffectiveMaxHops(target)
	if maxHops < 1 {
		maxHops = 1
	}
	if maxHops > 255 {
		maxHops = 255
	}
	retries := tr.config.GetEffectiveRetries(target)

	tc := newTCPTracer(
		tr.srcAddr,
		uint16(target.Port),
		maxHops,
		retries,
		tr.config.Timeout,
		tr.config.NextHopWait,
	)

	srcIP := net.ParseIP(tr.srcAddr)
	if srcIP == nil {
		srcIP = net.IPv4(0, 0, 0, 0)
	}
	dstIP := net.ParseIP(targetIP)
	if dstIP == nil {
		return nil, false, fmt.Errorf("invalid resolved target IP: %q", targetIP)
	}

	// ── Raw ICMP socket ─────────────────────────────────────────────────────
	icmpConn, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return nil, false, fmt.Errorf("open ICMP raw socket: %w (requires CAP_NET_RAW / root)", err)
	}
	defer icmpConn.Close()
	pcICMP := ipv4.NewPacketConn(icmpConn)

	// ── Raw TCP socket (send + receive) ─────────────────────────────────────
	tcpConn, err := net.ListenPacket("ip4:tcp", "0.0.0.0")
	if err != nil {
		return nil, false, fmt.Errorf("open TCP raw socket: %w (requires CAP_NET_RAW / root)", err)
	}
	defer tcpConn.Close()
	pcTCP := ipv4.NewPacketConn(tcpConn)

	// ── Start listener goroutines ────────────────────────────────────────────
	listenerCtx, listenerCancel := context.WithCancel(ctx)
	defer listenerCancel()

	go tc.listenICMP(listenerCtx, icmpConn, pcICMP)
	go tc.listenTCP(listenerCtx, tcpConn, pcTCP, targetIP)

	// ── TTL loop ─────────────────────────────────────────────────────────────
	hops := make([]HopResult, 0, maxHops)
	reachable := false
	dstAddr := &net.IPAddr{IP: dstIP}

	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			break
		}

		if err := pcTCP.SetTTL(ttl); err != nil {
			return hops, reachable, fmt.Errorf("set TTL %d: %w", ttl, err)
		}

		// Send `retries` SYN probes for this TTL value.
		probeSeqs := make([]uint32, retries)
		for r := 0; r < retries; r++ {
			seq := tc.nextSeq()
			probeSeqs[r] = seq
			tc.pending.Store(seq, pendingProbe{ttl: uint8(ttl), sentAt: time.Now()})

			pkt := buildSYNPacket(srcIP, dstIP, tc.srcPort, tc.dstPort, seq)
			if _, writeErr := pcTCP.WriteTo(pkt, nil, dstAddr); writeErr != nil {
				tc.pending.Delete(seq)
			}

			if r < retries-1 {
				time.Sleep(tc.hopWait)
			}
		}

		// Collect responses within the probe timeout window.
		deadline := time.Now().Add(tc.timeout)
		collectedBySeq := tc.collectResponses(ctx, probeSeqs, deadline)

		// Remove any remaining pending entries for this TTL (probes that timed out).
		for _, seq := range probeSeqs {
			tc.pending.Delete(seq)
		}

		// Build HopResult from the collected responses.
		hop := buildHopResult(ttl, retries, collectedBySeq, targetIP)
		hops = append(hops, hop)

		if hop.IsDestination {
			reachable = true
			break
		}
	}

	return hops, reachable, nil
}

// collectResponses waits for probe responses that match any of the given sequence
// numbers, returning a map from seqNum → probeResponse. It returns early when all
// sequences are accounted for, the deadline passes, or ctx is cancelled.
func (tc *tcpTracer) collectResponses(ctx context.Context, probeSeqs []uint32, deadline time.Time) map[uint32]probeResponse {
	collected := make(map[uint32]probeResponse, len(probeSeqs))
	seqSet := make(map[uint32]bool, len(probeSeqs))
	for _, s := range probeSeqs {
		seqSet[s] = true
	}

	for len(collected) < len(probeSeqs) {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}

		timer := time.NewTimer(remaining)
		select {
		case resp, ok := <-tc.responses:
			timer.Stop()
			if !ok {
				return collected
			}
			if seqSet[resp.seqNum] {
				collected[resp.seqNum] = resp
			}
		case <-timer.C:
			return collected
		case <-ctx.Done():
			timer.Stop()
			return collected
		}
	}
	return collected
}

// buildHopResult converts the collected probe responses for one TTL into a HopResult.
func buildHopResult(ttl, probesSent int, collectedBySeq map[uint32]probeResponse, targetIP string) HopResult {
	hop := HopResult{
		HopNumber:  ttl,
		ProbesSent: probesSent,
	}

	if len(collectedBySeq) == 0 {
		hop.IsTimeout = true
		hop.IPAddress = "*"
		hop.PacketLoss = 100.0
		return hop
	}

	// Accumulate latencies and determine consensus hop IP / destination flag.
	latencies := make([]float64, 0, len(collectedBySeq))
	hopIP := ""
	destReached := false

	for _, resp := range collectedBySeq {
		latMS := float64(resp.rtt.Microseconds()) / 1000.0
		if latMS > 0 {
			latencies = append(latencies, latMS)
		}
		if hopIP == "" {
			hopIP = resp.hopIP
		}
		if resp.isDest {
			destReached = true
		}
	}

	hop.IPAddress = hopIP
	hop.ProbesReceived = len(collectedBySeq)
	hop.PacketLoss = float64(probesSent-len(collectedBySeq)) / float64(probesSent) * 100.0

	if len(latencies) > 0 {
		var sum, minL, maxL float64
		minL = latencies[0]
		maxL = latencies[0]
		for _, l := range latencies {
			sum += l
			if l < minL {
				minL = l
			}
			if l > maxL {
				maxL = l
			}
		}
		hop.AvgLatency = sum / float64(len(latencies))
		hop.MinLatency = minL
		hop.MaxLatency = maxL
		hop.LastLatency = latencies[len(latencies)-1]

		if len(latencies) > 1 {
			var variance float64
			for _, l := range latencies {
				d := l - hop.AvgLatency
				variance += d * d
			}
			hop.StdDev = variance / float64(len(latencies)-1)
		}
	}

	// Reverse DNS.
	if hopIP != "" {
		if names, err := net.LookupAddr(hopIP); err == nil && len(names) > 0 {
			hop.Hostname = names[0]
		}
	}

	if destReached || (hopIP != "" && hopIP == targetIP) {
		hop.IsDestination = true
	}

	return hop
}

// listenICMP reads from the ICMP raw socket and forwards matched responses to tc.responses.
// It filters on our source and destination ports so concurrent traces on the same host
// do not cross-contaminate results.
func (tc *tcpTracer) listenICMP(ctx context.Context, conn net.PacketConn, pc *ipv4.PacketConn) {
	buf := make([]byte, 1600)
	for {
		if ctx.Err() != nil {
			return
		}

		// Short deadline so we can check ctx without blocking indefinitely.
		conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, _, src, err := pc.ReadFrom(buf)
		if err != nil {
			// net.Error with Timeout is expected; any other error closes the loop.
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return
		}

		hopIP := ""
		if src != nil {
			hopIP = src.String()
		}

		info, err := parseICMPTimeExceeded(buf[:n], hopIP)
		if err != nil {
			continue // not a Time Exceeded or unrelated packet
		}

		// Filter: must match our trace's source port and destination port.
		if info.SrcPort != tc.srcPort || info.DstPort != tc.dstPort {
			continue
		}

		val, ok := tc.pending.Load(info.SeqNum)
		if !ok {
			continue // not one of our probes
		}
		probe := val.(pendingProbe)

		select {
		case tc.responses <- probeResponse{
			seqNum: info.SeqNum,
			hopIP:  hopIP,
			rtt:    time.Since(probe.sentAt),
			isDest: false,
		}:
		default:
			// Drop if buffer full; probe will time out and be marked lost.
		}
	}
}

// listenTCP reads from the TCP raw socket and forwards matched SYN-ACK / RST
// responses to tc.responses, indicating the destination was reached.
func (tc *tcpTracer) listenTCP(ctx context.Context, conn net.PacketConn, pc *ipv4.PacketConn, targetIP string) {
	buf := make([]byte, 1600)
	for {
		if ctx.Err() != nil {
			return
		}

		conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, _, src, err := pc.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			return
		}

		// Only process responses from our target.
		if src == nil || src.String() != targetIP {
			continue
		}

		// buf[:n] is the TCP segment (ipv4.PacketConn strips the IP header).
		_, dstPort, flags, _, ackNum, err := parseTCPPacket(buf[:n])
		if err != nil {
			continue
		}

		// dstPort in the response is the original sender's source port (our srcPort).
		if dstPort != tc.srcPort {
			continue
		}

		isSYNACK := (flags & tcpFlagSYNACK) == tcpFlagSYNACK
		isRST := (flags & tcpFlagRST) != 0
		hasACK := (flags & tcpFlagACK) != 0

		if !isSYNACK && !isRST {
			continue
		}

		// Determine which probe sequence number this response correlates with.
		var matchSeq uint32
		found := false

		if isSYNACK || (isRST && hasACK) {
			// ackNum = our seqNum + 1
			candidateSeq := ackNum - 1
			if _, ok := tc.pending.Load(candidateSeq); ok {
				matchSeq = candidateSeq
				found = true
			}
		}

		if !found && isRST {
			// RST without ACK: correlate against any pending probe (best effort).
			tc.pending.Range(func(key, _ interface{}) bool {
				matchSeq = key.(uint32)
				found = true
				return false // stop after first
			})
		}

		if !found {
			continue
		}

		val, ok := tc.pending.Load(matchSeq)
		if !ok {
			continue
		}
		probe := val.(pendingProbe)

		select {
		case tc.responses <- probeResponse{
			seqNum: matchSeq,
			hopIP:  targetIP,
			rtt:    time.Since(probe.sentAt),
			isDest: true,
		}:
		default:
		}
	}
}
