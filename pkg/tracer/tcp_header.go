package tracer

import (
	"encoding/binary"
	"fmt"
	"net"
)

// TCP flag constants (9-bit field).
const (
	tcpFlagFIN    = uint16(0x001)
	tcpFlagSYN    = uint16(0x002)
	tcpFlagRST    = uint16(0x004)
	tcpFlagPSH    = uint16(0x008)
	tcpFlagACK    = uint16(0x010)
	tcpFlagSYNACK = tcpFlagSYN | tcpFlagACK
)

// tcpHeader represents a minimal 20-byte TCP header (no options).
type tcpHeader struct {
	SrcPort         uint16
	DstPort         uint16
	SeqNum          uint32
	AckNum          uint32
	DataOffsetFlags uint16 // upper 4 bits = data offset (in 32-bit words); lower 9 bits = flags
	Window          uint16
	Checksum        uint16
	UrgentPtr       uint16
}

// newSYNHeader builds a TCP SYN header with zero checksum (to be computed separately).
func newSYNHeader(srcPort, dstPort uint16, seqNum uint32) *tcpHeader {
	return &tcpHeader{
		SrcPort:         srcPort,
		DstPort:         dstPort,
		SeqNum:          seqNum,
		AckNum:          0,
		DataOffsetFlags: (5 << 12) | tcpFlagSYN, // data offset 5 (20 bytes) + SYN flag
		Window:          65535,
		Checksum:        0,
		UrgentPtr:       0,
	}
}

// marshal serializes the TCP header to wire format (big-endian, 20 bytes).
func (h *tcpHeader) marshal() []byte {
	buf := make([]byte, 20)
	binary.BigEndian.PutUint16(buf[0:2], h.SrcPort)
	binary.BigEndian.PutUint16(buf[2:4], h.DstPort)
	binary.BigEndian.PutUint32(buf[4:8], h.SeqNum)
	binary.BigEndian.PutUint32(buf[8:12], h.AckNum)
	binary.BigEndian.PutUint16(buf[12:14], h.DataOffsetFlags)
	binary.BigEndian.PutUint16(buf[14:16], h.Window)
	binary.BigEndian.PutUint16(buf[16:18], h.Checksum)
	binary.BigEndian.PutUint16(buf[18:20], h.UrgentPtr)
	return buf
}

// buildSYNPacket constructs a complete TCP SYN segment with correct checksum.
// The returned bytes are the TCP segment only (no IP header); the OS fills in the IP header.
func buildSYNPacket(srcIP, dstIP net.IP, srcPort, dstPort uint16, seqNum uint32) []byte {
	hdr := newSYNHeader(srcPort, dstPort, seqNum)
	raw := hdr.marshal()
	hdr.Checksum = tcpChecksum(srcIP, dstIP, raw)
	return hdr.marshal()
}

// tcpChecksum computes the TCP checksum using the standard pseudo-header method (RFC 793).
func tcpChecksum(srcIP, dstIP net.IP, tcpData []byte) uint16 {
	src := srcIP.To4()
	dst := dstIP.To4()
	if src == nil || dst == nil {
		return 0
	}

	// Pseudo-header layout: srcIP(4) + dstIP(4) + zero(1) + proto(1) + tcp-len(2)
	buf := make([]byte, 12+len(tcpData))
	copy(buf[0:4], src)
	copy(buf[4:8], dst)
	buf[8] = 0
	buf[9] = 6 // IPPROTO_TCP
	binary.BigEndian.PutUint16(buf[10:12], uint16(len(tcpData)))
	copy(buf[12:], tcpData)

	return internetChecksum(buf)
}

// internetChecksum computes the RFC 1071 one's-complement checksum.
func internetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 != 0 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// parseTCPPacket extracts key fields from a raw TCP segment (no IP header).
// Returns srcPort, dstPort, flags (9-bit), seqNum, ackNum.
func parseTCPPacket(data []byte) (srcPort, dstPort uint16, flags uint16, seqNum, ackNum uint32, err error) {
	if len(data) < 20 {
		err = fmt.Errorf("TCP segment too short: %d bytes (need 20)", len(data))
		return
	}
	srcPort = binary.BigEndian.Uint16(data[0:2])
	dstPort = binary.BigEndian.Uint16(data[2:4])
	seqNum = binary.BigEndian.Uint32(data[4:8])
	ackNum = binary.BigEndian.Uint32(data[8:12])
	// DataOffsetFlags: upper 4 bits = data offset; bits 8-0 = flags
	flags = binary.BigEndian.Uint16(data[12:14]) & 0x1ff
	return
}
