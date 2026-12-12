package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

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

func inspectOuterEthernetPacket(packet []byte, serverPorts hostServerPorts, stats *outerCaptureStats) {
	if len(packet) < 14 {
		return
	}
	ipOffset := 14
	etherType := binary.BigEndian.Uint16(packet[12:14])
	if etherType == 0x8100 || etherType == 0x88a8 {
		if len(packet) < 18 {
			return
		}
		etherType = binary.BigEndian.Uint16(packet[16:18])
		ipOffset = 18
	}
	if etherType != 0x0800 || len(packet) < ipOffset+20 || packet[ipOffset]>>4 != 4 {
		return
	}
	stats.ipv4PacketCount++
	ipHeaderLength := int(packet[ipOffset]&0x0f) * 4
	if ipHeaderLength < 20 || len(packet) < ipOffset+ipHeaderLength {
		return
	}
	if binary.BigEndian.Uint16(packet[ipOffset+6:ipOffset+8])&0x3fff != 0 {
		stats.ipv4FragmentPackets++
	}
	protocol := packet[ipOffset+9]
	if protocol == 50 {
		stats.rawESPPackets++
		return
	}
	if protocol != 17 || len(packet) < ipOffset+ipHeaderLength+8 {
		return
	}
	stats.udpPacketCount++
	ipPacketLength := int(binary.BigEndian.Uint16(packet[ipOffset+2 : ipOffset+4]))
	if ipPacketLength < ipHeaderLength+8 || ipOffset+ipPacketLength > len(packet) {
		return
	}
	udpOffset := ipOffset + ipHeaderLength
	udpLength := int(binary.BigEndian.Uint16(packet[udpOffset+4 : udpOffset+6]))
	if udpLength < 8 || udpOffset+udpLength > ipOffset+ipPacketLength {
		return
	}
	sourcePort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset:udpOffset+2]), serverPorts)
	destinationPort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset+2:udpOffset+4]), serverPorts)
	payload := packet[udpOffset+8 : udpOffset+udpLength]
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
	packetLength := 20 + 8 + len(payload)
	if packetLength > 65535 {
		t.Fatal("ICMP echo request is too large")
	}
	packet := make([]byte, packetLength)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(packetLength))
	packet[6] = 0x40
	packet[8] = 64
	packet[9] = 1
	sourceBytes := sourceAddress.As4()
	destinationBytes := destinationAddress.As4()
	copy(packet[12:16], sourceBytes[:])
	copy(packet[16:20], destinationBytes[:])
	binary.BigEndian.PutUint16(packet[10:12], internetChecksum(packet[:20]))
	packet[20] = 8
	binary.BigEndian.PutUint16(packet[24:26], identifier)
	binary.BigEndian.PutUint16(packet[26:28], sequence)
	copy(packet[28:], payload)
	binary.BigEndian.PutUint16(packet[22:24], internetChecksum(packet[20:]))
	return packet
}

func buildICMPEchoReply(t *testing.T, request []byte) []byte {
	t.Helper()
	requestEcho, headerLength, packetLength, err := parseICMPEchoPacket(request)
	if err != nil {
		t.Fatalf("parse ICMP echo request: %v", err)
	}
	if requestEcho.reply {
		t.Fatal("ICMP echo request has reply type")
	}
	reply := append([]byte{}, request[:packetLength]...)
	copy(reply[12:16], request[16:20])
	copy(reply[16:20], request[12:16])
	reply[8] = 64
	reply[10] = 0
	reply[11] = 0
	binary.BigEndian.PutUint16(reply[10:12], internetChecksum(reply[:headerLength]))
	reply[headerLength] = 0
	reply[headerLength+2] = 0
	reply[headerLength+3] = 0
	binary.BigEndian.PutUint16(reply[headerLength+2:headerLength+4], internetChecksum(reply[headerLength:]))
	return reply
}

func validateICMPEchoReply(request []byte, reply []byte) error {
	requestEcho, _, _, err := parseICMPEchoPacket(request)
	if err != nil {
		return E.Cause(err, "parse ICMP echo request")
	}
	replyEcho, _, _, err := parseICMPEchoPacket(reply)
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

func parseICMPEchoPacket(packet []byte) (icmpEchoPacket, int, int, error) {
	if len(packet) < 28 || packet[0]>>4 != 4 {
		return icmpEchoPacket{}, 0, 0, E.New("invalid IPv4 ICMP packet")
	}
	headerLength := int(packet[0]&0x0f) * 4
	packetLength := int(binary.BigEndian.Uint16(packet[2:4]))
	if headerLength < 20 || packetLength < headerLength+8 || packetLength > len(packet) || packet[9] != 1 {
		return icmpEchoPacket{}, 0, 0, E.New("invalid IPv4 ICMP lengths or protocol")
	}
	if internetChecksum(packet[:headerLength]) != 0 || internetChecksum(packet[headerLength:packetLength]) != 0 {
		return icmpEchoPacket{}, 0, 0, E.New("invalid IPv4 or ICMP checksum")
	}
	icmpType := packet[headerLength]
	if icmpType != 0 && icmpType != 8 || packet[headerLength+1] != 0 {
		return icmpEchoPacket{}, 0, 0, E.New("packet is not ICMP echo")
	}
	var sourceBytes [4]byte
	var destinationBytes [4]byte
	copy(sourceBytes[:], packet[12:16])
	copy(destinationBytes[:], packet[16:20])
	return icmpEchoPacket{
		sourceAddress:      netip.AddrFrom4(sourceBytes),
		destinationAddress: netip.AddrFrom4(destinationBytes),
		identifier:         binary.BigEndian.Uint16(packet[headerLength+4 : headerLength+6]),
		sequence:           binary.BigEndian.Uint16(packet[headerLength+6 : headerLength+8]),
		payload:            append([]byte{}, packet[headerLength+8:packetLength]...),
		reply:              icmpType == 0,
	}, headerLength, packetLength, nil
}

func internetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
