package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	cookieTestPayloadSecurityAssociation = 33
	cookieTestPayloadKeyExchange         = 34
	cookieTestPayloadNonce               = 40
	cookieTestPayloadNotify              = 41
	cookieTestNotifyInvalidKeyExchange   = 17
	cookieTestNotifyCookie               = 16390
	cookieTestGroupMODP1024              = 2
	cookieTestGroupMODP2048              = 14
	cookieTestGroupCurve25519            = 31
)

type cookieCapturePacket struct {
	initiatorSPI           uint64
	responderSPI           uint64
	response               bool
	rawLength              int
	firstPayload           uint8
	keyExchangeGroup       uint16
	nonce                  []byte
	cookies                [][]byte
	invalidKeyExchanges    []uint16
	offeredDHGroups        []uint16
	hasSecurityAssociation bool
	hasKeyExchange         bool
	hasNonce               bool
	raw                    []byte
	payloads               []cookieCapturePayload
}

type cookieCapturePayload struct {
	payloadType uint8
	critical    bool
	body        []byte
}

type cookieDropDialer struct {
	N.Dialer
	dropOnce sync.Once
	dropped  chan struct{}
}

type cookieDropConn struct {
	net.Conn
	dialer *cookieDropDialer
}

func (d *cookieDropDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, dialError := d.Dialer.DialContext(ctx, network, destination)
	if dialError != nil {
		return nil, dialError
	}
	if network == N.NetworkUDP && destination.Port == ikev2.NATTPort {
		return &cookieDropConn{Conn: conn, dialer: d}, nil
	}
	return conn, nil
}

func (c *cookieDropConn) Write(packet []byte) (int, error) {
	c.dialer.dropOnce.Do(func() {
		close(c.dialer.dropped)
	})
	return len(packet), nil
}

func TestStrongSwanClientCookieInvalidKERetryToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	serverContext, cancelServer := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		PresharedKey:     []byte(strongSwanInteropPSK),
		AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.82.0.2/32")},
		Routes:           []netip.Prefix{netip.MustParsePrefix("10.82.0.1/32")},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create IKEv2 cookie server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close IKEv2 cookie server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start IKEv2 cookie server: %v", startError)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "cookie-client",
		TemplateName: "cookie-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: "10.82.0.1/32",
			PresharedKey:          strongSwanInteropPSK,
		},
	})
	runCookieContainerCommand(t, strongSwanClient, "iptables", "-I", "OUTPUT", "-p", "udp", "-m", "conntrack", "--ctorigdstport", "4500", "-j", "DROP")
	fillerErrors := make(chan error, 3)
	for fillerIndex := 1; fillerIndex <= 3; fillerIndex++ {
		fillerName := "filler-" + strconv.Itoa(fillerIndex)
		go func() {
			fillerErrors <- startCookieFiller(strongSwanClient, fillerName)
		}()
	}
	for range 3 {
		fillerError := <-fillerErrors
		if fillerError != nil {
			t.Fatal(fillerError)
		}
	}
	waitForCookieInitialResponses(t, strongSwanClient, 3)
	for fillerIndex := 1; fillerIndex <= 3; fillerIndex++ {
		fillerName := "filler-" + strconv.Itoa(fillerIndex)
		runCookieContainerCommand(t, strongSwanClient, "swanctl", "--terminate", "--ike", fillerName, "--force")
	}
	runCookieContainerCommand(t, strongSwanClient, "iptables", "-D", "OUTPUT", "-p", "udp", "-m", "conntrack", "--ctorigdstport", "4500", "-j", "DROP")
	strongSwanClient.initiate(t)
	ping := strongSwanClient.startPing(t, "10.82.0.2", "10.82.0.1")
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read cookie interop inner packet: %v", readError)
	}
	reply := buildICMPEchoReply(t, dataPacket)
	writeError := writeServerDataPacket(server, reply)
	if writeError != nil {
		t.Fatalf("write cookie interop inner packet: %v", writeError)
	}
	ping.wait(t)
	capturePath := strongSwanClient.stopCapture(t)
	packets, captureError := readCookieCapture(capturePath, false)
	if captureError != nil {
		t.Fatalf("read strongSwan cookie capture: %v", captureError)
	}
	assertCookieInvalidKERetry(t, packets, cookieTestGroupMODP1024, true, false)
}

func TestClientCookieInvalidKERetryToStrongSwan(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "cookie-server",
		TemplateName: "server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: "10.83.0.1/32",
			AddressPool:          "10.83.0.2/32",
			PresharedKey:         strongSwanInteropPSK,
		},
		InnerAddress:        "10.83.0.1/32",
		PublishDynamicPorts: true,
		CookieThreshold:     1,
	})
	serverDialer := &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress}
	fillerContext, cancelFiller := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancelFiller)
	dropDialer := &cookieDropDialer{Dialer: serverDialer, dropped: make(chan struct{})}
	fillerClient := newCookieInteropClient(t, fillerContext, dropDialer, nil)
	t.Cleanup(func() {
		closeError := fillerClient.Close()
		if closeError != nil {
			t.Errorf("close filler IKEv2 client: %v", closeError)
		}
	})
	fillerStartError := fillerClient.Start()
	if fillerStartError != nil {
		t.Fatalf("start filler IKEv2 client: %v", fillerStartError)
	}
	select {
	case <-dropDialer.dropped:
	case <-fillerContext.Done():
		t.Fatalf("wait for dropped filler IKE_AUTH: %v", fillerContext.Err())
	}
	clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client := newCookieInteropClient(t, clientContext, serverDialer, configurations)
	t.Cleanup(func() {
		closeError := client.Close()
		if closeError != nil {
			t.Errorf("close target IKEv2 client: %v", closeError)
		}
	})
	clientStartError := client.Start()
	if clientStartError != nil {
		t.Fatalf("start target IKEv2 client: %v", clientStartError)
	}
	configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	clientAddress := netip.MustParsePrefix("10.83.0.2/32")
	serverRoute := netip.MustParsePrefix("10.83.0.1/32")
	if !slices.Contains(configuration.Addresses, clientAddress) || !slices.Contains(configuration.Routes, serverRoute) {
		t.Fatalf("unexpected cookie tunnel configuration: %+v", configuration)
	}
	strongSwanServer.waitForInstalledChild(t)
	request := buildICMPEchoRequest(t, clientAddress.Addr(), serverRoute.Addr(), 0x8300, 1, []byte("sing-ikev2-cookie-retry"))
	writeError := writeClientDataPacket(client, request)
	if writeError != nil {
		t.Fatalf("write cookie client inner packet: %v", writeError)
	}
	readContext, cancelRead := context.WithTimeout(clientContext, 15*time.Second)
	reply, readError := readClientDataPacket(readContext, client)
	cancelRead()
	if readError != nil {
		t.Fatalf("read cookie client inner packet: %v", readError)
	}
	validationError := validateICMPEchoReply(request, reply)
	if validationError != nil {
		t.Fatalf("validate cookie client inner reply: %v", validationError)
	}
	capturePath := strongSwanServer.stopCapture(t)
	packets, captureError := readCookieCapture(capturePath, false)
	if captureError != nil {
		t.Fatalf("read Go client cookie capture: %v", captureError)
	}
	assertCookieInvalidKERetry(t, packets, cookieTestGroupCurve25519, false, true)
}

func newCookieInteropClient(
	t *testing.T,
	ctx context.Context,
	dialer N.Dialer,
	configurations chan ikev2.TunnelConfiguration,
) *ikev2.Client {
	t.Helper()
	options := ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  ctx,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(strongSwanInteropPSK),
		},
		Dialer: dialer,
	}
	if configurations != nil {
		options.OnTunnelConfiguration = recordTunnelConfigurations(configurations)
	}
	client, clientError := ikev2.NewClient(options)
	if clientError != nil {
		t.Fatalf("create cookie IKEv2 client: %v", clientError)
	}
	return client
}

func runCookieContainerCommand(t *testing.T, container *strongSwanContainer, arguments ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	commandArguments := append([]string{"exec", container.name}, arguments...)
	output, commandError := runDockerCommand(ctx, commandArguments...)
	if commandError != nil {
		t.Fatalf("run cookie container command: %v", commandError)
	}
	return output
}

func startCookieFiller(container *strongSwanContainer, fillerName string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	output, commandError := runDockerCommand(ctx,
		"exec", container.name,
		"swanctl", "--initiate", "--ike", fillerName, "--timeout", "1",
	)
	if commandError != nil && !bytes.Contains([]byte(output), []byte("not established after 1000ms")) {
		return E.Cause(commandError, "start cookie filler ", fillerName)
	}
	return nil
}

func waitForCookieInitialResponses(t *testing.T, container *strongSwanContainer, expected int) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	capturePath := container.logsDirectory + "/outer.pcap"
	for time.Now().Before(deadline) {
		packets, captureError := readCookieCapture(capturePath, true)
		if captureError == nil {
			responseSPIs := make(map[uint64]struct{})
			for packetIndex := range packets {
				packet := packets[packetIndex]
				if packet.response && packet.responderSPI != 0 && packet.hasSecurityAssociation && packet.hasKeyExchange && packet.hasNonce {
					responseSPIs[packet.initiatorSPI] = struct{}{}
				}
			}
			if len(responseSPIs) >= expected {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("wait for %d filler IKE_SA_INIT responses", expected)
}

func assertCookieInvalidKERetry(
	t *testing.T,
	packets []cookieCapturePacket,
	initialGroup uint16,
	requireZeroErrorSPI bool,
	requireStableRetryPayloads bool,
) {
	t.Helper()
	candidateSPIs := make(map[uint64]struct{})
	for packetIndex := range packets {
		packet := packets[packetIndex]
		if packet.response && len(packet.cookies) == 1 {
			candidateSPIs[packet.initiatorSPI] = struct{}{}
		}
	}
	var lastError error
	for candidateSPI := range candidateSPIs {
		candidatePackets := make([]cookieCapturePacket, 0, 8)
		for packetIndex := range packets {
			if packets[packetIndex].initiatorSPI == candidateSPI {
				candidatePackets = append(candidatePackets, packets[packetIndex])
			}
		}
		assertionError := validateCookieInvalidKERetry(candidatePackets, initialGroup, requireZeroErrorSPI, requireStableRetryPayloads)
		if assertionError == nil {
			return
		}
		lastError = assertionError
	}
	t.Fatalf("capture did not contain COOKIE -> INVALID_KE(14) -> success with stable SPIi/Ni/cookie; candidates=%d last error=%v", len(candidateSPIs), lastError)
}

func validateCookieInvalidKERetry(
	packets []cookieCapturePacket,
	initialGroup uint16,
	requireZeroErrorSPI bool,
	requireStableRetryPayloads bool,
) error {
	state := 0
	var nonce []byte
	var cookie []byte
	var initialRequest cookieCapturePacket
	var precedingRequest cookieCapturePacket
	for packetIndex := range packets {
		packet := packets[packetIndex]
		switch state {
		case 0:
			if packet.response || packet.keyExchangeGroup != initialGroup || len(packet.cookies) != 0 || !slices.Contains(packet.offeredDHGroups, cookieTestGroupMODP2048) {
				continue
			}
			if len(packet.nonce) < 16 || packet.responderSPI != 0 {
				return E.New("invalid initial cookie retry request")
			}
			nonce = append([]byte(nil), packet.nonce...)
			initialRequest = packet
			precedingRequest = packet
			state = 1
		case 1:
			if !packet.response || len(packet.cookies) != 1 {
				continue
			}
			if requireZeroErrorSPI && packet.responderSPI != 0 {
				return E.New("COOKIE response has a non-zero responder SPI")
			}
			if packet.rawLength > precedingRequest.rawLength {
				return E.New("COOKIE response exceeds request length")
			}
			cookie = append([]byte(nil), packet.cookies[0]...)
			state = 2
		case 2:
			if packet.response || packet.keyExchangeGroup != initialGroup || len(packet.cookies) != 1 {
				continue
			}
			if packet.firstPayload != cookieTestPayloadNotify || packet.responderSPI != 0 || !bytes.Equal(packet.nonce, nonce) || !bytes.Equal(packet.cookies[0], cookie) {
				return E.New("COOKIE retry changed SPIr, Ni, cookie, or first payload")
			}
			normalizedRetry, normalizationError := removeCookieCapturePayload(packet.raw)
			if normalizationError != nil || !bytes.Equal(normalizedRetry, initialRequest.raw) {
				return E.New("COOKIE retry changed payloads other than prepending COOKIE")
			}
			precedingRequest = packet
			state = 3
		case 3:
			if !packet.response || !slices.Contains(packet.invalidKeyExchanges, cookieTestGroupMODP2048) {
				continue
			}
			if requireZeroErrorSPI && packet.responderSPI != 0 {
				return E.New("INVALID_KE response has a non-zero responder SPI")
			}
			if packet.rawLength > precedingRequest.rawLength {
				return E.New("INVALID_KE response exceeds request length")
			}
			state = 4
		case 4:
			if packet.response || packet.keyExchangeGroup != cookieTestGroupMODP2048 || len(packet.cookies) != 1 {
				continue
			}
			if packet.firstPayload != cookieTestPayloadNotify || packet.responderSPI != 0 || !bytes.Equal(packet.nonce, nonce) || !bytes.Equal(packet.cookies[0], cookie) {
				return E.New("INVALID_KE retry changed SPIr, Ni, or cookie")
			}
			if requireStableRetryPayloads && !equalCookieRetryPayloads(initialRequest.payloads, packet.payloads) {
				return E.New("INVALID_KE retry changed a payload other than COOKIE or KE")
			}
			state = 5
		case 5:
			if packet.response && packet.responderSPI != 0 && packet.hasSecurityAssociation && packet.hasKeyExchange && packet.hasNonce {
				return nil
			}
		}
	}
	return E.New("incomplete cookie retry sequence at state ", state)
}

func readCookieCapture(path string, tolerateTruncatedTail bool) ([]cookieCapturePacket, error) {
	capture, readError := os.ReadFile(path)
	if readError != nil {
		return nil, E.Cause(readError, "read cookie pcap")
	}
	if len(capture) < 24 {
		return nil, E.New("truncated cookie pcap global header")
	}
	var byteOrder binary.ByteOrder
	switch {
	case bytes.Equal(capture[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}), bytes.Equal(capture[0:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		byteOrder = binary.LittleEndian
	case bytes.Equal(capture[0:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}), bytes.Equal(capture[0:4], []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		byteOrder = binary.BigEndian
	default:
		return nil, E.New("unknown cookie pcap byte order")
	}
	if byteOrder.Uint32(capture[20:24]) != 1 {
		return nil, E.New("cookie capture is not Ethernet pcap")
	}
	packets := make([]cookieCapturePacket, 0, 16)
	offset := 24
	for offset < len(capture) {
		if len(capture)-offset < 16 {
			if tolerateTruncatedTail {
				break
			}
			return nil, E.New("truncated cookie pcap packet header")
		}
		capturedLength := int(byteOrder.Uint32(capture[offset+8 : offset+12]))
		offset += 16
		if capturedLength < 0 || capturedLength > len(capture)-offset {
			if tolerateTruncatedTail {
				break
			}
			return nil, E.New("truncated cookie pcap packet")
		}
		packet, ikePacket := parseCookieEthernetPacket(capture[offset:offset+capturedLength], captureHostServerPorts(path))
		if ikePacket {
			packets = append(packets, packet)
		}
		offset += capturedLength
	}
	return packets, nil
}

func parseCookieEthernetPacket(packet []byte, serverPorts hostServerPorts) (cookieCapturePacket, bool) {
	if len(packet) < 14 {
		return cookieCapturePacket{}, false
	}
	ipOffset := 14
	etherType := binary.BigEndian.Uint16(packet[12:14])
	if etherType == 0x8100 || etherType == 0x88a8 {
		if len(packet) < 18 {
			return cookieCapturePacket{}, false
		}
		etherType = binary.BigEndian.Uint16(packet[16:18])
		ipOffset = 18
	}
	if etherType != 0x0800 || len(packet) < ipOffset+20 || packet[ipOffset]>>4 != 4 {
		return cookieCapturePacket{}, false
	}
	ipHeaderLength := int(packet[ipOffset]&0x0f) * 4
	if ipHeaderLength < 20 || len(packet) < ipOffset+ipHeaderLength+8 || packet[ipOffset+9] != 17 {
		return cookieCapturePacket{}, false
	}
	ipLength := int(binary.BigEndian.Uint16(packet[ipOffset+2 : ipOffset+4]))
	if ipLength < ipHeaderLength+8 || ipOffset+ipLength > len(packet) {
		return cookieCapturePacket{}, false
	}
	udpOffset := ipOffset + ipHeaderLength
	udpLength := int(binary.BigEndian.Uint16(packet[udpOffset+4 : udpOffset+6]))
	if udpLength < 8 || udpOffset+udpLength > ipOffset+ipLength {
		return cookieCapturePacket{}, false
	}
	sourcePort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset:udpOffset+2]), serverPorts)
	destinationPort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset+2:udpOffset+4]), serverPorts)
	if sourcePort != 500 && destinationPort != 500 {
		return cookieCapturePacket{}, false
	}
	return parseCookieIKEPacket(packet[udpOffset+8 : udpOffset+udpLength])
}

func parseCookieIKEPacket(packet []byte) (cookieCapturePacket, bool) {
	if len(packet) < 28 || packet[18] != 34 || binary.BigEndian.Uint32(packet[20:24]) != 0 {
		return cookieCapturePacket{}, false
	}
	packetLength := int(binary.BigEndian.Uint32(packet[24:28]))
	if packetLength < 28 || packetLength > len(packet) {
		return cookieCapturePacket{}, false
	}
	result := cookieCapturePacket{
		initiatorSPI: binary.BigEndian.Uint64(packet[0:8]),
		responderSPI: binary.BigEndian.Uint64(packet[8:16]),
		response:     packet[19]&0x20 != 0,
		rawLength:    packetLength,
		firstPayload: packet[16],
		raw:          append([]byte(nil), packet[:packetLength]...),
	}
	nextPayload := packet[16]
	offset := 28
	for payloadCount := 0; nextPayload != 0 && payloadCount < 256; payloadCount++ {
		if offset+4 > packetLength {
			return cookieCapturePacket{}, false
		}
		payloadType := nextPayload
		nextPayload = packet[offset]
		payloadLength := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		if payloadLength < 4 || payloadLength > packetLength-offset {
			return cookieCapturePacket{}, false
		}
		payloadBody := packet[offset+4 : offset+payloadLength]
		result.payloads = append(result.payloads, cookieCapturePayload{
			payloadType: payloadType,
			critical:    packet[offset+1]&0x80 != 0,
			body:        append([]byte(nil), payloadBody...),
		})
		switch payloadType {
		case cookieTestPayloadSecurityAssociation:
			result.hasSecurityAssociation = true
			result.offeredDHGroups = append(result.offeredDHGroups, parseCookieOfferedDHGroups(payloadBody)...)
		case cookieTestPayloadKeyExchange:
			if len(payloadBody) >= 4 {
				result.hasKeyExchange = true
				result.keyExchangeGroup = binary.BigEndian.Uint16(payloadBody[0:2])
			}
		case cookieTestPayloadNonce:
			result.hasNonce = true
			result.nonce = append([]byte(nil), payloadBody...)
		case cookieTestPayloadNotify:
			if len(payloadBody) >= 4 {
				spiSize := int(payloadBody[1])
				if spiSize <= len(payloadBody)-4 {
					notification := binary.BigEndian.Uint16(payloadBody[2:4])
					data := payloadBody[4+spiSize:]
					switch notification {
					case cookieTestNotifyCookie:
						result.cookies = append(result.cookies, append([]byte(nil), data...))
					case cookieTestNotifyInvalidKeyExchange:
						if len(data) == 2 {
							result.invalidKeyExchanges = append(result.invalidKeyExchanges, binary.BigEndian.Uint16(data))
						}
					}
				}
			}
		}
		offset += payloadLength
	}
	if nextPayload != 0 || offset != packetLength {
		return cookieCapturePacket{}, false
	}
	return result, true
}

func removeCookieCapturePayload(packet []byte) ([]byte, error) {
	if len(packet) < 32 || packet[16] != cookieTestPayloadNotify {
		return nil, E.New("cookie retry does not start with a notify payload")
	}
	payloadLength := int(binary.BigEndian.Uint16(packet[30:32]))
	if payloadLength < 8 || payloadLength > len(packet)-28 {
		return nil, E.New("invalid leading cookie payload length")
	}
	payloadBody := packet[32 : 28+payloadLength]
	if len(payloadBody) < 4 || binary.BigEndian.Uint16(payloadBody[2:4]) != cookieTestNotifyCookie {
		return nil, E.New("leading notify is not COOKIE")
	}
	normalized := make([]byte, len(packet)-payloadLength)
	copy(normalized[:28], packet[:28])
	normalized[16] = packet[28]
	binary.BigEndian.PutUint32(normalized[24:28], uint32(len(normalized)))
	copy(normalized[28:], packet[28+payloadLength:])
	return normalized, nil
}

func equalCookieRetryPayloads(initial []cookieCapturePayload, retried []cookieCapturePayload) bool {
	filteredInitial := filterCookieRetryPayloads(initial)
	filteredRetried := filterCookieRetryPayloads(retried)
	if len(filteredInitial) != len(filteredRetried) {
		return false
	}
	for payloadIndex := range filteredInitial {
		initialPayload := filteredInitial[payloadIndex]
		retriedPayload := filteredRetried[payloadIndex]
		if initialPayload.payloadType != retriedPayload.payloadType ||
			initialPayload.critical != retriedPayload.critical ||
			!bytes.Equal(initialPayload.body, retriedPayload.body) {
			return false
		}
	}
	return true
}

func filterCookieRetryPayloads(payloads []cookieCapturePayload) []cookieCapturePayload {
	filtered := make([]cookieCapturePayload, 0, len(payloads))
	for payloadIndex := range payloads {
		payload := payloads[payloadIndex]
		if payload.payloadType == cookieTestPayloadKeyExchange {
			continue
		}
		if payload.payloadType == cookieTestPayloadNotify && len(payload.body) >= 4 &&
			binary.BigEndian.Uint16(payload.body[2:4]) == cookieTestNotifyCookie {
			continue
		}
		filtered = append(filtered, payload)
	}
	return filtered
}

func parseCookieOfferedDHGroups(payload []byte) []uint16 {
	groups := make([]uint16, 0, 4)
	proposalOffset := 0
	for proposalOffset < len(payload) {
		if len(payload)-proposalOffset < 8 {
			return groups
		}
		proposalLength := int(binary.BigEndian.Uint16(payload[proposalOffset+2 : proposalOffset+4]))
		spiSize := int(payload[proposalOffset+6])
		if proposalLength < 8+spiSize || proposalLength > len(payload)-proposalOffset {
			return groups
		}
		transformOffset := proposalOffset + 8 + spiSize
		proposalEnd := proposalOffset + proposalLength
		for transformOffset < proposalEnd {
			if proposalEnd-transformOffset < 8 {
				return groups
			}
			transformLength := int(binary.BigEndian.Uint16(payload[transformOffset+2 : transformOffset+4]))
			if transformLength < 8 || transformLength > proposalEnd-transformOffset {
				return groups
			}
			if payload[transformOffset+4] == 4 {
				group := binary.BigEndian.Uint16(payload[transformOffset+6 : transformOffset+8])
				if !slices.Contains(groups, group) {
					groups = append(groups, group)
				}
			}
			transformOffset += transformLength
		}
		proposalOffset = proposalEnd
	}
	return groups
}
