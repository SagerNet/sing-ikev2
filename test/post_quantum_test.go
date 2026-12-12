package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	postQuantumPSK                  = "sing-ikev2-post-quantum"
	postQuantumExchangeType         = 43
	postQuantumFollowupExchangeType = 44
	postQuantumTransformType        = 6
	postQuantumMLKEM768             = 36
	postQuantumMLKEM1024            = 37
)

type postQuantumCaptureStats struct {
	intermediateRequests  int
	intermediateResponses int
	intermediateFragments int
	followupRequests      int
	followupResponses     int
	offeredMLKEM          map[uint16]int
	selectedMLKEM         map[uint16]int
}

func TestStrongSwanClientToServerPostQuantumKeyExchange(t *testing.T) {
	t.Parallel()
	requireStrongSwanPostQuantumInterop(t)
	clientAddress := netip.MustParseAddr("10.140.0.2")
	serverAddress := netip.MustParseAddr("10.140.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(postQuantumPSK)},
		PostQuantum:      ikev2.PostQuantumKeyExchangePreferred,
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create IKEv2 server: %v", err)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close IKEv2 server: %v", closeError)
		}
	})
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "post-quantum-client",
		TemplateName: "postquantum-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          postQuantumPSK,
			KeyExchange:           "ke1_none-ke1_mlkem768",
		},
		PostQuantum:  true,
		UserspaceESP: true,
	})
	strongSwanClient.initiate(t)
	strongSwanClient.waitForNegotiatedAlgorithms(t, "ML_KEM_768")
	ping := strongSwanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read server inner packet: %v", err)
	}
	request, _, _, err := parseICMPEchoPacket(dataPacket)
	if err != nil {
		t.Fatalf("parse strongSwan ICMP echo request: %v", err)
	}
	if request.reply || request.sourceAddress != clientAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected strongSwan ICMP echo request: %+v", request)
	}
	err = writeServerDataPacket(server, buildICMPEchoReply(t, dataPacket))
	if err != nil {
		t.Fatalf("write server inner packet: %v", err)
	}
	ping.wait(t)
	capturePath := strongSwanClient.stopCapture(t)
	captureStats, err := readPostQuantumCapture(capturePath)
	if err != nil {
		t.Fatalf("read post-quantum packet capture: %v", err)
	}
	assertPostQuantumIntermediateExchange(t, captureStats, postQuantumMLKEM768)
}

func TestClientToStrongSwanServerPostQuantumKeyExchange(t *testing.T) {
	t.Parallel()
	requireStrongSwanPostQuantumInterop(t)
	const (
		classical = "aes128gcm16-prfsha256-curve25519"
		hybrid    = classical + "-ke1_mlkem1024"
	)
	for _, testCase := range []struct {
		name      string
		mode      ikev2.PostQuantumKeyExchangeMode
		proposals string
	}{
		{"required", ikev2.PostQuantumKeyExchangeRequired, hybrid},
		{"preferred", ikev2.PostQuantumKeyExchangePreferred, hybrid + "," + classical},
		{"fallback", ikev2.PostQuantumKeyExchangePreferred, classical},
		{"incompatible", ikev2.PostQuantumKeyExchangeRequired, classical},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			testPostQuantumClient(t, testCase.mode, testCase.proposals, testCase.proposals != classical)
		})
	}
}

func testPostQuantumClient(t *testing.T, mode ikev2.PostQuantumKeyExchangeMode, proposals string, hybrid bool) {
	t.Helper()
	clientAddress := netip.MustParsePrefix("10.141.0.2/32")
	serverRoute := netip.MustParsePrefix("10.141.0.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "post-quantum-server",
		TemplateName: "postquantum-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverRoute.String(),
			AddressPool:          clientAddress.String(),
			PresharedKey:         postQuantumPSK,
			KeyExchange:          proposals,
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
		PostQuantum:         true,
		UserspaceESP:        true,
	})
	clientContext, cancelClient := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  clientContext,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		Dialer:   &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress},
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(postQuantumPSK),
		},
		PostQuantum:           mode,
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create IKEv2 client: %v", err)
	}
	t.Cleanup(func() {
		closeError := client.Close()
		if closeError != nil {
			t.Errorf("close IKEv2 client: %v", closeError)
		}
	})
	err = client.Start()
	if err != nil {
		t.Fatalf("start IKEv2 client: %v", err)
	}
	if !hybrid && mode == ikev2.PostQuantumKeyExchangeRequired {
		err = waitClientFailure(t, client, 15*time.Second)
		if !strings.Contains(err.Error(), "NO_PROPOSAL_CHOSEN") {
			t.Fatalf("expected NO_PROPOSAL_CHOSEN, got %v", err)
		}
		return
	}
	waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	strongSwanServer.waitForInstalledChild(t)
	if hybrid {
		strongSwanServer.waitForNegotiatedAlgorithms(t, "ML_KEM_1024")
	}
	request := buildICMPEchoRequest(t,
		clientAddress.Addr(),
		serverRoute.Addr(),
		0x1d40,
		1,
		[]byte("sing-ikev2-post-quantum"),
	)
	err = writeClientDataPacket(client, request)
	if err != nil {
		t.Fatalf("write client inner packet: %v", err)
	}
	readContext, cancelRead := context.WithTimeout(clientContext, 15*time.Second)
	reply, err := readClientDataPacket(readContext, client)
	cancelRead()
	if err != nil {
		t.Fatalf("read client inner packet: %v", err)
	}
	err = validateICMPEchoReply(request, reply)
	if err != nil {
		t.Fatalf("validate strongSwan ICMP echo reply: %v", err)
	}
	capturePath := strongSwanServer.stopCapture(t)
	captureStats, err := readPostQuantumCapture(capturePath)
	if err != nil {
		t.Fatalf("read post-quantum packet capture: %v", err)
	}
	if hybrid {
		assertPostQuantumIntermediateExchange(t, captureStats, postQuantumMLKEM1024)
	} else if len(captureStats.selectedMLKEM) > 0 || captureStats.intermediateRequests > 0 {
		t.Fatal("unexpected additional exchange with a classical peer")
	}
}

func assertPostQuantumIntermediateExchange(t *testing.T, stats postQuantumCaptureStats, expectedMethod uint16) {
	t.Helper()
	if stats.intermediateRequests == 0 || stats.intermediateResponses == 0 {
		t.Fatalf("packet capture did not observe an IKE_INTERMEDIATE exchange: %+v", stats)
	}
	if stats.intermediateFragments == 0 {
		t.Fatalf("packet capture did not observe a fragmented IKE_INTERMEDIATE message: %+v", stats)
	}
	if stats.offeredMLKEM[expectedMethod] == 0 {
		t.Fatalf("packet capture did not observe an offered ML-KEM transform %d: %+v", expectedMethod, stats)
	}
	if stats.selectedMLKEM[expectedMethod] == 0 {
		t.Fatalf("packet capture did not observe the selected ML-KEM transform %d: %+v", expectedMethod, stats)
	}
}

func readPostQuantumCapture(path string) (postQuantumCaptureStats, error) {
	stats := postQuantumCaptureStats{
		offeredMLKEM:  make(map[uint16]int),
		selectedMLKEM: make(map[uint16]int),
	}
	capture, err := os.ReadFile(path)
	if err != nil {
		return stats, E.Cause(err, "read pcap")
	}
	if len(capture) < 24 {
		return stats, E.New("truncated pcap global header")
	}
	var byteOrder binary.ByteOrder
	switch {
	case bytes.Equal(capture[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}), bytes.Equal(capture[0:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		byteOrder = binary.LittleEndian
	case bytes.Equal(capture[0:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}), bytes.Equal(capture[0:4], []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		byteOrder = binary.BigEndian
	default:
		return stats, E.New("unknown pcap byte order")
	}
	offset := 24
	for offset < len(capture) {
		if len(capture)-offset < 16 {
			break
		}
		capturedLength := int(byteOrder.Uint32(capture[offset+8 : offset+12]))
		offset += 16
		if capturedLength < 0 || capturedLength > len(capture)-offset {
			break
		}
		inspectPostQuantumEthernetPacket(capture[offset:offset+capturedLength], captureHostServerPorts(path), &stats)
		offset += capturedLength
	}
	return stats, nil
}

func inspectPostQuantumEthernetPacket(packet []byte, serverPorts hostServerPorts, stats *postQuantumCaptureStats) {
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
	ipHeaderLength := int(packet[ipOffset]&0x0f) * 4
	if ipHeaderLength < 20 || len(packet) < ipOffset+ipHeaderLength {
		return
	}
	if packet[ipOffset+9] != 17 || len(packet) < ipOffset+ipHeaderLength+8 {
		return
	}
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
		inspectPostQuantumIKEPacket(payload, stats)
		return
	}
	if sourcePort != 4500 && destinationPort != 4500 {
		return
	}
	if len(payload) >= 4 && binary.BigEndian.Uint32(payload[0:4]) == 0 {
		inspectPostQuantumIKEPacket(payload[4:], stats)
	}
}

func inspectPostQuantumIKEPacket(packet []byte, stats *postQuantumCaptureStats) {
	if len(packet) < 28 {
		return
	}
	nextPayload := packet[16]
	exchangeType := packet[18]
	flags := packet[19]
	if exchangeType == postQuantumExchangeType {
		if flags&0x20 != 0 {
			stats.intermediateResponses++
		} else {
			stats.intermediateRequests++
		}
		if nextPayload == 53 {
			stats.intermediateFragments++
		}
		return
	}
	if exchangeType == postQuantumFollowupExchangeType {
		if flags&0x20 != 0 {
			stats.followupResponses++
		} else {
			stats.followupRequests++
		}
		return
	}
	if exchangeType != 34 {
		return
	}
	collectPostQuantumTransforms(packet, nextPayload, flags&0x20 != 0, stats)
}

func collectPostQuantumTransforms(packet []byte, firstPayload byte, response bool, stats *postQuantumCaptureStats) {
	currentType := firstPayload
	offset := 28
	for currentType != 0 && offset+4 <= len(packet) {
		payloadLength := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		if payloadLength < 4 || offset+payloadLength > len(packet) {
			return
		}
		if currentType == 33 {
			collectPostQuantumProposals(packet[offset+4:offset+payloadLength], response, stats)
		}
		currentType = packet[offset]
		offset += payloadLength
	}
}

func collectPostQuantumProposals(data []byte, response bool, stats *postQuantumCaptureStats) {
	for len(data) >= 8 {
		proposalLength := int(binary.BigEndian.Uint16(data[2:4]))
		if proposalLength < 8 || proposalLength > len(data) {
			return
		}
		spiSize := int(data[6])
		if 8+spiSize > proposalLength {
			return
		}
		transforms := data[8+spiSize : proposalLength]
		for len(transforms) >= 8 {
			transformLength := int(binary.BigEndian.Uint16(transforms[2:4]))
			if transformLength < 8 || transformLength > len(transforms) {
				return
			}
			if transforms[4] == postQuantumTransformType {
				transformID := binary.BigEndian.Uint16(transforms[6:8])
				if response {
					stats.selectedMLKEM[transformID]++
				} else {
					stats.offeredMLKEM[transformID]++
				}
			}
			transforms = transforms[transformLength:]
		}
		data = data[proposalLength:]
	}
}
