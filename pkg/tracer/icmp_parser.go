package tracer

import (
	"encoding/binary"
	"fmt"
)

const (
	icmpTypeTimeExceeded = uint8(11)
	icmpCodeTTLExceeded  = uint8(0)
)

// icmpTimeExceededInfo holds the parsed hop IP and original probe identifiers
// extracted from an ICMP Time Exceeded message.
type icmpTimeExceededInfo struct {
	// HopIP is the address of the router that generated the ICMP message
	// (populated by the caller from the ReadFrom source address).
	HopIP string

	// SrcPort / DstPort / SeqNum identify the original TCP probe.
	SrcPort uint16
	DstPort uint16
	SeqNum  uint32
}

// parseICMPTimeExceeded parses an ICMP Time Exceeded packet.
//
// data is the raw ICMP payload as returned by ipv4.PacketConn.ReadFrom — it
// starts with the 8-byte ICMP header, NOT the outer IP header (ipv4.PacketConn
// strips the outer IP header before delivery).
//
// hopIP is the source address returned by ReadFrom (the router that sent this
// ICMP message).
//
// The ICMP payload layout for Type 11 Code 0:
//
//	Byte 0:     ICMP type (11)
//	Byte 1:     ICMP code (0)
//	Bytes 2-3:  checksum
//	Bytes 4-7:  unused
//	Bytes 8+:   original IP datagram header + first 8 bytes of original transport
//
// For TCP probes, those 8 bytes are: srcPort(2) | dstPort(2) | seqNum(4),
// which is exactly enough to correlate with the outstanding probe.
func parseICMPTimeExceeded(data []byte, hopIP string) (*icmpTimeExceededInfo, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("ICMP data too short: %d bytes (need at least 8)", len(data))
	}

	icmpType := data[0]
	icmpCode := data[1]
	if icmpType != icmpTypeTimeExceeded || icmpCode != icmpCodeTTLExceeded {
		return nil, fmt.Errorf("not ICMP Time Exceeded: type=%d code=%d", icmpType, icmpCode)
	}

	// Bytes 8+ are the original (inner) IP datagram.
	innerIPStart := 8
	if len(data) < innerIPStart+20 {
		return nil, fmt.Errorf("ICMP payload too short for inner IP header: %d bytes", len(data))
	}

	innerIHL := int(data[innerIPStart]&0x0f) * 4
	tcpStart := innerIPStart + innerIHL

	// RFC 792 guarantees at least 8 bytes of the original datagram's transport
	// header are present after the inner IP header.
	if len(data) < tcpStart+8 {
		return nil, fmt.Errorf("ICMP payload too short for inner TCP fragment: need %d, have %d",
			tcpStart+8, len(data))
	}

	// TCP first 8 bytes: srcPort(2) | dstPort(2) | seqNum(4)
	srcPort := binary.BigEndian.Uint16(data[tcpStart : tcpStart+2])
	dstPort := binary.BigEndian.Uint16(data[tcpStart+2 : tcpStart+4])
	seqNum := binary.BigEndian.Uint32(data[tcpStart+4 : tcpStart+8])

	return &icmpTimeExceededInfo{
		HopIP:   hopIP,
		SrcPort: srcPort,
		DstPort: dstPort,
		SeqNum:  seqNum,
	}, nil
}
