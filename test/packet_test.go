package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	E "github.com/sagernet/sing/common/exceptions"
)

type outerCaptureStats struct {
	capturedPacketCount                    int
	ipv4PacketCount                        int
	udpPacketCount                         int
	udp500Packets                          int
	udp500NonIKESAInitPackets              int
	ike4500Packets                         int
	esp4500Packets                         int
	rawESPPackets                          int
	ipv4FragmentPackets                    int
	invalidKEMODP2048PacketCount           int
	initiatorSignatureHashIKESAInitPackets int
	responderSignatureHashIKESAInitPackets int
}

type icmpEchoPacket struct {
	sourceAddress      netip.Addr
	destinationAddress netip.Addr
	identifier         uint16
	sequence           uint16
	payload            []byte
	reply              bool
}

func (c *strongSwanContainer) assertNATTOnly(t *testing.T) outerCaptureStats {
	t.Helper()
	capturePath := c.stopCapture(t)
	stats, err := readOuterCapture(capturePath)
	if err != nil {
		t.Fatalf("read strongSwan outer packet capture: %v", err)
	}
	if stats.udp500Packets == 0 {
		t.Fatalf("packet capture did not observe IKE on UDP 500: %+v\n%s", stats, c.captureDiagnostics())
	}
	if stats.ike4500Packets == 0 {
		t.Fatalf("packet capture did not observe an IKE non-ESP marker on UDP 4500: %+v\n%s", stats, c.captureDiagnostics())
	}
	if stats.esp4500Packets == 0 {
		t.Fatalf("packet capture did not observe UDP-encapsulated ESP on UDP 4500: %+v\n%s", stats, c.captureDiagnostics())
	}
	if stats.rawESPPackets != 0 {
		t.Fatalf("packet capture observed %d raw ESP packets", stats.rawESPPackets)
	}
	return stats
}

func (c *strongSwanContainer) assertSignatureHashAlgorithms(t *testing.T, stats outerCaptureStats) {
	t.Helper()
	if stats.initiatorSignatureHashIKESAInitPackets == 0 {
		t.Fatalf("packet capture did not observe SIGNATURE_HASH_ALGORITHMS in an initiator IKE_SA_INIT: %+v\n%s", stats, c.captureDiagnostics())
	}
	if stats.responderSignatureHashIKESAInitPackets == 0 {
		t.Fatalf("packet capture did not observe SIGNATURE_HASH_ALGORITHMS in a responder IKE_SA_INIT: %+v\n%s", stats, c.captureDiagnostics())
	}
}

func (c *strongSwanContainer) captureDiagnostics() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := runDockerCommand(ctx,
		"exec", c.name,
		"tcpdump", "-nn", "-e", "-vv", "-c", "120", "-r", "/interop/logs/outer.pcap",
	)
	if err != nil {
		return err.Error()
	}
	return boundedDiagnosticText(output)
}

func readOuterCapture(path string) (outerCaptureStats, error) {
	capture, err := os.ReadFile(path)
	if err != nil {
		return outerCaptureStats{}, E.Cause(err, "read pcap")
	}
	if len(capture) < 24 {
		return outerCaptureStats{}, E.New("truncated pcap global header")
	}
	var byteOrder binary.ByteOrder
	switch {
	case bytes.Equal(capture[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}), bytes.Equal(capture[0:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		byteOrder = binary.LittleEndian
	case bytes.Equal(capture[0:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}), bytes.Equal(capture[0:4], []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		byteOrder = binary.BigEndian
	default:
		return outerCaptureStats{}, E.New("unknown pcap byte order")
	}
	if byteOrder.Uint32(capture[20:24]) != 1 {
		return outerCaptureStats{}, E.New("strongSwan capture is not Ethernet pcap")
	}
	var stats outerCaptureStats
	offset := 24
	for offset < len(capture) {
		if len(capture)-offset < 16 {
			return outerCaptureStats{}, E.New("truncated pcap packet header")
		}
		capturedLength := int(byteOrder.Uint32(capture[offset+8 : offset+12]))
		offset += 16
		if capturedLength < 0 || capturedLength > len(capture)-offset {
			return outerCaptureStats{}, E.New("truncated pcap packet data")
		}
		stats.capturedPacketCount++
		inspectOuterEthernetPacket(capture[offset:offset+capturedLength], captureHostServerPorts(path), &stats)
		offset += capturedLength
	}
	return stats, nil
}

type capturedIPPacket struct {
	ip              header.IPv4
	fragment        bool
	rawESP          bool
	sourcePort      uint16
	destinationPort uint16
	udpPayload      []byte
}

func parseCapturedIPPacket(packet []byte, serverPorts hostServerPorts) (capturedIPPacket, error) {
	if len(packet) < header.EthernetMinimumSize {
		return capturedIPPacket{}, nil
	}
	etherType := uint16(header.Ethernet(packet).Type())
	packet = packet[header.EthernetMinimumSize:]
	if etherType == 0x8100 || etherType == 0x88a8 {
		if len(packet) < 4 {
			return capturedIPPacket{}, nil
		}
		etherType = binary.BigEndian.Uint16(packet[2:])
		packet = packet[4:]
	}
	if etherType != uint16(header.IPv4ProtocolNumber) || len(packet) < header.IPv4MinimumSize || header.IPVersion(packet) != header.IPv4Version {
		return capturedIPPacket{}, nil
	}
	ip := header.IPv4(packet)
	if !ip.IsValid(len(ip)) {
		return capturedIPPacket{}, E.New("invalid capture IPv4 header or length")
	}
	captured := capturedIPPacket{
		ip:       ip,
		fragment: ip.IsFragment(),
		rawESP:   ip.Protocol() == 50,
	}
	if captured.fragment || ip.TransportProtocol() != header.UDPProtocolNumber {
		return captured, nil
	}
	udp := header.UDP(ip.Payload())
	if !udp.IsValid(len(udp)) {
		return captured, E.New("invalid capture UDP length")
	}
	captured.sourcePort = containerCapturePort(udp.SourcePort(), serverPorts)
	captured.destinationPort = containerCapturePort(udp.DestinationPort(), serverPorts)
	captured.udpPayload = udp[:udp.Length()].Payload()
	return captured, nil
}

func inspectOuterEthernetPacket(packet []byte, serverPorts hostServerPorts, stats *outerCaptureStats) {
	captured, _ := parseCapturedIPPacket(packet, serverPorts)
	if captured.ip == nil {
		return
	}
	stats.ipv4PacketCount++
	if captured.fragment {
		stats.ipv4FragmentPackets++
	}
	if captured.rawESP {
		stats.rawESPPackets++
		return
	}
	if captured.udpPayload == nil {
		return
	}
	stats.udpPacketCount++
	sourcePort, destinationPort := captured.sourcePort, captured.destinationPort
	payload := captured.udpPayload
	if sourcePort == 500 || destinationPort == 500 {
		stats.udp500Packets++
		if len(payload) < 28 || payload[18] != 34 {
			stats.udp500NonIKESAInitPackets++
		}
		inspectIKEPacket(payload, stats)
	}
	if sourcePort != 4500 && destinationPort != 4500 {
		return
	}
	if len(payload) >= 4 && binary.BigEndian.Uint32(payload[0:4]) == 0 {
		stats.ike4500Packets++
		inspectIKEPacket(payload[4:], stats)
		return
	}
	if len(payload) >= 8 {
		stats.esp4500Packets++
	}
}

func inspectIKEPacket(packet []byte, stats *outerCaptureStats) {
	if len(packet) < 28 {
		return
	}
	packetLength := int(binary.BigEndian.Uint32(packet[24:28]))
	if packetLength < 28 || packetLength > len(packet) {
		return
	}
	nextPayload := packet[16]
	exchangeType := packet[18]
	flags := packet[19]
	messageID := binary.BigEndian.Uint32(packet[20:24])
	containsSignatureHashAlgorithms := false
	offset := 28
	for nextPayload != 0 {
		if offset+4 > packetLength {
			return
		}
		payloadType := nextPayload
		nextPayload = packet[offset]
		payloadLength := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		if payloadLength < 4 || offset+payloadLength > packetLength {
			return
		}
		if payloadType == 41 && payloadLength >= 8 {
			spiSize := int(packet[offset+5])
			dataOffset := offset + 8 + spiSize
			notificationType := binary.BigEndian.Uint16(packet[offset+6 : offset+8])
			if notificationType == 16431 {
				containsSignatureHashAlgorithms = true
			}
			if dataOffset+2 <= offset+payloadLength && notificationType == 17 && binary.BigEndian.Uint16(packet[dataOffset:dataOffset+2]) == 14 {
				stats.invalidKEMODP2048PacketCount++
			}
		}
		offset += payloadLength
	}
	if exchangeType != 34 || messageID != 0 || !containsSignatureHashAlgorithms {
		return
	}
	if flags&0x20 != 0 && flags&0x08 == 0 {
		stats.responderSignatureHashIKESAInitPackets++
	} else if flags&0x20 == 0 && flags&0x08 != 0 {
		stats.initiatorSignatureHashIKESAInitPackets++
	}
}

func buildICMPEchoRequest(t *testing.T, sourceAddress netip.Addr, destinationAddress netip.Addr, identifier uint16, sequence uint16, payload []byte) []byte {
	t.Helper()
	if !sourceAddress.Is4() || !destinationAddress.Is4() {
		t.Fatal("ICMP echo helper requires IPv4 addresses")
	}
	packetLength := header.IPv4MinimumSize + header.ICMPv4MinimumSize + len(payload)
	if packetLength > 65535 {
		t.Fatal("ICMP echo request is too large")
	}
	ip := make(header.IPv4, packetLength)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(packetLength),
		Flags:       header.IPv4FlagDontFragment,
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     sourceAddress,
		DstAddr:     destinationAddress,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmp := header.ICMPv4(ip.Payload())
	icmp.SetType(header.ICMPv4Echo)
	icmp.SetIdent(identifier)
	icmp.SetSequence(sequence)
	copy(icmp.Payload(), payload)
	icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
	return ip
}

func buildICMPEchoReply(t *testing.T, request []byte) []byte {
	t.Helper()
	requestEcho, err := parseICMPEchoPacket(request)
	if err != nil {
		t.Fatalf("parse ICMP echo request: %v", err)
	}
	if requestEcho.reply {
		t.Fatal("ICMP echo request has reply type")
	}
	reply := buildICMPEchoReplyBytes(request)
	reply.SetTTL(64)
	reply.SetChecksum(^reply.CalculateChecksum())
	return reply
}

func buildICMPEchoReplyBytes(ip header.IPv4) header.IPv4 {
	reply := header.IPv4(bytes.Clone(ip[:ip.TotalLength()]))
	reply.SetSourceAddr(ip.DestinationAddr())
	reply.SetDestinationAddr(ip.SourceAddr())
	icmp := header.ICMPv4(reply.Payload())
	icmp.SetType(header.ICMPv4EchoReply)
	icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
	return reply
}

func validateICMPEchoReply(request []byte, reply []byte) error {
	requestEcho, err := parseICMPEchoPacket(request)
	if err != nil {
		return E.Cause(err, "parse ICMP echo request")
	}
	replyEcho, err := parseICMPEchoPacket(reply)
	if err != nil {
		return E.Cause(err, "parse ICMP echo reply")
	}
	if requestEcho.reply || !replyEcho.reply {
		return E.New("unexpected ICMP echo types")
	}
	if requestEcho.sourceAddress != replyEcho.destinationAddress || requestEcho.destinationAddress != replyEcho.sourceAddress {
		return E.New("ICMP echo reply addresses do not match request")
	}
	if requestEcho.identifier != replyEcho.identifier || requestEcho.sequence != replyEcho.sequence {
		return E.New("ICMP echo reply identifier does not match request")
	}
	if !bytes.Equal(requestEcho.payload, replyEcho.payload) {
		return E.New("ICMP echo reply payload does not match request")
	}
	return nil
}

func parseICMPEchoPacket(packet []byte) (icmpEchoPacket, error) {
	ip := header.IPv4(packet)
	if !ip.IsValid(len(ip)) || ip.PayloadLength() < header.ICMPv4MinimumSize || ip.TransportProtocol() != header.ICMPv4ProtocolNumber {
		return icmpEchoPacket{}, E.New("invalid IPv4 ICMP packet")
	}
	icmp := header.ICMPv4(ip.Payload())
	if !ip.IsChecksumValid() || checksum.Checksum(icmp, 0) != 0xffff {
		return icmpEchoPacket{}, E.New("invalid IPv4 or ICMP checksum")
	}
	if icmp.Type() != header.ICMPv4EchoReply && icmp.Type() != header.ICMPv4Echo || icmp.Code() != 0 {
		return icmpEchoPacket{}, E.New("packet is not ICMP echo")
	}
	return icmpEchoPacket{
		sourceAddress:      ip.SourceAddr(),
		destinationAddress: ip.DestinationAddr(),
		identifier:         icmp.Ident(),
		sequence:           icmp.Sequence(),
		payload:            bytes.Clone(icmp.Payload()),
		reply:              icmp.Type() == header.ICMPv4EchoReply,
	}, nil
}
