package test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const strongSwanInteropPSK = "sing-ikev2-interop"

const (
	containerMasqueradedIKEPort  uint16 = 5500
	containerMasqueradedNATTPort uint16 = 5501
)

type hostServerPorts struct {
	ike          uint16
	natTraversal uint16
}

var (
	hostServerPortsByTest    sync.Map
	hostServerPortsByCapture sync.Map
)

func dockerPublishedAddress(t *testing.T, container string, port string) netip.AddrPort {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	output, err := runDockerCommand(ctx, "port", container, port)
	if err != nil {
		t.Fatalf("read published port %s for %s: %v", port, container, err)
	}
	address, err := netip.ParseAddrPort(strings.TrimSpace(output))
	if err != nil {
		t.Fatalf("parse published port %s for %s: %v", port, container, err)
	}
	return address
}

func containerCapturePort(port uint16, serverPorts hostServerPorts) uint16 {
	switch port {
	case containerMasqueradedIKEPort, serverPorts.ike:
		return ikev2.IKEPort
	case containerMasqueradedNATTPort, serverPorts.natTraversal:
		return ikev2.NATTPort
	}
	return port
}

func captureHostServerPorts(path string) hostServerPorts {
	serverPorts, _ := hostServerPortsByCapture.Load(path)
	ports, _ := serverPorts.(hostServerPorts)
	return ports
}

func registerCaptureHostServerPorts(t *testing.T, capturePath string) []string {
	loaded, found := hostServerPortsByTest.Load(t)
	if !found {
		return nil
	}
	serverPorts := loaded.(hostServerPorts)
	hostServerPortsByCapture.Store(capturePath, serverPorts)
	t.Cleanup(func() { hostServerPortsByCapture.Delete(capturePath) })
	return []string{
		"--env", "IKEV2_REMOTE_IKE_PORT=" + strconv.Itoa(int(serverPorts.ike)),
		"--env", "IKEV2_REMOTE_NATT_PORT=" + strconv.Itoa(int(serverPorts.natTraversal)),
	}
}

func listenHostServer(t *testing.T) (net.PacketConn, net.PacketConn) {
	t.Helper()
	ikePacketConn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen for IKE: %v", err)
	}
	t.Cleanup(func() { _ = ikePacketConn.Close() })
	nattPacketConn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen for NAT-T: %v", err)
	}
	t.Cleanup(func() { _ = nattPacketConn.Close() })
	hostServerPortsByTest.Store(t, hostServerPorts{
		ike:          M.SocksaddrFromNet(ikePacketConn.LocalAddr()).Port,
		natTraversal: M.SocksaddrFromNet(nattPacketConn.LocalAddr()).Port,
	})
	t.Cleanup(func() { hostServerPortsByTest.Delete(t) })
	return ikePacketConn, nattPacketConn
}

type loopbackServer struct {
	transport        ikev2.ServerTransportOptions
	address          M.Socksaddr
	natTraversalPort uint16
	tcpPort          uint16
}

func listenLoopbackServer(t *testing.T, tcpEncapsulation bool) loopbackServer {
	t.Helper()
	ikePacketConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for IKE: %v", err)
	}
	t.Cleanup(func() { _ = ikePacketConn.Close() })
	nattPacketConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for NAT-T: %v", err)
	}
	t.Cleanup(func() { _ = nattPacketConn.Close() })
	server := loopbackServer{
		transport: ikev2.ServerTransportOptions{
			PacketConns: []ikev2.ServerPacketConn{
				{Conn: ikePacketConn},
				{Conn: nattPacketConn, NATTraversal: true},
			},
		},
		address:          M.SocksaddrFromNet(ikePacketConn.LocalAddr()).Unwrap(),
		natTraversalPort: M.SocksaddrFromNet(nattPacketConn.LocalAddr()).Port,
	}
	if tcpEncapsulation {
		tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen for IKE over TCP: %v", err)
		}
		t.Cleanup(func() { _ = tcpListener.Close() })
		server.transport.TCPListener = tcpListener
		server.tcpPort = M.SocksaddrFromNet(tcpListener.Addr()).Port
	}
	return server
}

func listenServerTransport(t *testing.T) ikev2.ServerTransportOptions {
	t.Helper()
	ikePacketConn, nattPacketConn := listenHostServer(t)
	return ikev2.ServerTransportOptions{
		PacketConns: []ikev2.ServerPacketConn{
			{Conn: ikePacketConn},
			{Conn: nattPacketConn, NATTraversal: true},
		},
	}
}

const (
	fragmentationPayloadSecurityAssociation = 33
	fragmentationPayloadKeyExchange         = 34
	fragmentationPayloadNonce               = 40
	fragmentationPayloadNotify              = 41
	fragmentationPayloadEncrypted           = 46
	fragmentationPayloadEncryptedFragment   = 53

	fragmentationExchangeIKESAInit = 34
	fragmentationExchangeIKEAuth   = 35

	fragmentationNotifySupported = 16430

	fragmentationTransformEncryption = 1
	fragmentationEncryptionAESCBC    = 12
	fragmentationEncryptionAESGCM16  = 20

	fragmentationIKEPacketLimit  = 1248
	fragmentationIPv4PacketLimit = 1280
)

type fragmentationCapturePayload struct {
	kind uint8
	body []byte
}

type fragmentationCaptureFragment struct {
	number uint16
	total  uint16
}

type fragmentationCaptureIKEPacket struct {
	raw             []byte
	ipv4PacketSize  int
	sourcePort      uint16
	destinationPort uint16
	natTraversal    bool
	initiatorSPI    uint64
	responderSPI    uint64
	nextPayload     uint8
	exchangeType    uint8
	flags           uint8
	messageID       uint32
	payloads        []fragmentationCapturePayload
	fragment        *fragmentationCaptureFragment
}

type fragmentationCapture struct {
	ikePackets       []fragmentationCaptureIKEPacket
	udp500Packets    int
	ike4500Packets   int
	esp4500Packets   int
	nattKeepalives   int
	rawESPPackets    int
	ipv4Fragments    int
	fragmentedPacket int
}

func readFragmentationCapture(path string) (fragmentationCapture, error) {
	captureData, readError := os.ReadFile(path)
	if readError != nil {
		return fragmentationCapture{}, E.Cause(readError, "read RFC 7383 pcap")
	}
	if len(captureData) < 24 {
		return fragmentationCapture{}, E.New("truncated RFC 7383 pcap global header")
	}
	var byteOrder binary.ByteOrder
	switch {
	case bytes.Equal(captureData[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}), bytes.Equal(captureData[0:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		byteOrder = binary.LittleEndian
	case bytes.Equal(captureData[0:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}), bytes.Equal(captureData[0:4], []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		byteOrder = binary.BigEndian
	default:
		return fragmentationCapture{}, E.New("unknown RFC 7383 pcap byte order")
	}
	if byteOrder.Uint32(captureData[20:24]) != 1 {
		return fragmentationCapture{}, E.New("RFC 7383 capture is not Ethernet pcap")
	}
	var capture fragmentationCapture
	serverPorts := captureHostServerPorts(path)
	offset := 24
	for offset < len(captureData) {
		if len(captureData)-offset < 16 {
			return fragmentationCapture{}, E.New("truncated RFC 7383 pcap packet header")
		}
		capturedLength := int(byteOrder.Uint32(captureData[offset+8 : offset+12]))
		offset += 16
		if capturedLength < 0 || capturedLength > len(captureData)-offset {
			return fragmentationCapture{}, E.New("truncated RFC 7383 pcap packet data")
		}
		inspectError := inspectFragmentationEthernetPacket(captureData[offset:offset+capturedLength], serverPorts, &capture)
		if inspectError != nil {
			return fragmentationCapture{}, inspectError
		}
		offset += capturedLength
	}
	return capture, nil
}

func inspectFragmentationEthernetPacket(packet []byte, serverPorts hostServerPorts, capture *fragmentationCapture) error {
	if len(packet) < 14 {
		return nil
	}
	ipOffset := 14
	etherType := binary.BigEndian.Uint16(packet[12:14])
	if etherType == 0x8100 || etherType == 0x88a8 {
		if len(packet) < 18 {
			return nil
		}
		etherType = binary.BigEndian.Uint16(packet[16:18])
		ipOffset = 18
	}
	if etherType != 0x0800 || len(packet) < ipOffset+20 || packet[ipOffset]>>4 != 4 {
		return nil
	}
	ipHeaderLength := int(packet[ipOffset]&0x0f) * 4
	if ipHeaderLength < 20 || len(packet) < ipOffset+ipHeaderLength {
		return E.New("invalid RFC 7383 capture IPv4 header")
	}
	ipPacketLength := int(binary.BigEndian.Uint16(packet[ipOffset+2 : ipOffset+4]))
	if ipPacketLength < ipHeaderLength || ipOffset+ipPacketLength > len(packet) {
		return E.New("invalid RFC 7383 capture IPv4 length")
	}
	fragmentField := binary.BigEndian.Uint16(packet[ipOffset+6 : ipOffset+8])
	if fragmentField&0x3fff != 0 {
		capture.ipv4Fragments++
		return nil
	}
	protocol := packet[ipOffset+9]
	if protocol == 50 {
		capture.rawESPPackets++
		return nil
	}
	if protocol != 17 || ipPacketLength < ipHeaderLength+8 {
		return nil
	}
	udpOffset := ipOffset + ipHeaderLength
	udpLength := int(binary.BigEndian.Uint16(packet[udpOffset+4 : udpOffset+6]))
	if udpLength < 8 || udpOffset+udpLength > ipOffset+ipPacketLength {
		return E.New("invalid RFC 7383 capture UDP length")
	}
	sourcePort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset:udpOffset+2]), serverPorts)
	destinationPort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset+2:udpOffset+4]), serverPorts)
	udpPayload := packet[udpOffset+8 : udpOffset+udpLength]
	natTraversal := false
	ikeData := udpPayload
	if sourcePort == 500 || destinationPort == 500 {
		capture.udp500Packets++
	} else if sourcePort == 4500 || destinationPort == 4500 {
		if len(udpPayload) == 1 && udpPayload[0] == 0xff {
			capture.nattKeepalives++
			return nil
		}
		if len(udpPayload) < 4 || binary.BigEndian.Uint32(udpPayload[0:4]) != 0 {
			if len(udpPayload) >= 8 {
				capture.esp4500Packets++
			}
			return nil
		}
		capture.ike4500Packets++
		natTraversal = true
		ikeData = udpPayload[4:]
	} else {
		return nil
	}
	ikePacket, parseError := parseFragmentationIKEPacket(ikeData)
	if parseError != nil {
		return parseError
	}
	ikePacket.ipv4PacketSize = ipPacketLength
	ikePacket.sourcePort = sourcePort
	ikePacket.destinationPort = destinationPort
	ikePacket.natTraversal = natTraversal
	capture.ikePackets = append(capture.ikePackets, ikePacket)
	if ikePacket.fragment != nil {
		capture.fragmentedPacket++
	}
	return nil
}

func parseFragmentationDatagram(packet []byte, natTraversal bool) (fragmentationCaptureIKEPacket, bool, error) {
	ikeData := packet
	if natTraversal {
		if len(packet) < 4 || binary.BigEndian.Uint32(packet[0:4]) != 0 {
			return fragmentationCaptureIKEPacket{}, false, nil
		}
		ikeData = packet[4:]
	}
	ikePacket, parseError := parseFragmentationIKEPacket(ikeData)
	if parseError != nil {
		return fragmentationCaptureIKEPacket{}, true, parseError
	}
	ikePacket.natTraversal = natTraversal
	return ikePacket, true, nil
}

func parseFragmentationIKEPacket(packet []byte) (fragmentationCaptureIKEPacket, error) {
	if len(packet) < 28 {
		return fragmentationCaptureIKEPacket{}, E.New("truncated RFC 7383 capture IKE header")
	}
	packetLength := int(binary.BigEndian.Uint32(packet[24:28]))
	if packetLength != len(packet) {
		return fragmentationCaptureIKEPacket{}, E.New("RFC 7383 capture IKE length mismatch: ", packetLength, " != ", len(packet))
	}
	result := fragmentationCaptureIKEPacket{
		raw:          append([]byte(nil), packet...),
		initiatorSPI: binary.BigEndian.Uint64(packet[0:8]),
		responderSPI: binary.BigEndian.Uint64(packet[8:16]),
		nextPayload:  packet[16],
		exchangeType: packet[18],
		flags:        packet[19],
		messageID:    binary.BigEndian.Uint32(packet[20:24]),
	}
	if result.nextPayload == fragmentationPayloadEncryptedFragment {
		if len(packet) < 36 {
			return fragmentationCaptureIKEPacket{}, E.New("truncated RFC 7383 SKF payload")
		}
		payloadLength := int(binary.BigEndian.Uint16(packet[30:32]))
		if payloadLength != len(packet)-28 || payloadLength < 9 {
			return fragmentationCaptureIKEPacket{}, E.New("invalid RFC 7383 SKF payload length")
		}
		fragmentNumber := binary.BigEndian.Uint16(packet[32:34])
		totalFragments := binary.BigEndian.Uint16(packet[34:36])
		if fragmentNumber == 0 || totalFragments == 0 || fragmentNumber > totalFragments {
			return fragmentationCaptureIKEPacket{}, E.New("invalid RFC 7383 fragment numbering: ", fragmentNumber, "/", totalFragments)
		}
		result.fragment = &fragmentationCaptureFragment{number: fragmentNumber, total: totalFragments}
		return result, nil
	}
	if result.exchangeType != fragmentationExchangeIKESAInit {
		return result, nil
	}
	payloads, payloadError := parseFragmentationCapturePayloads(packet[16], packet[28:])
	if payloadError != nil {
		return fragmentationCaptureIKEPacket{}, payloadError
	}
	result.payloads = payloads
	return result, nil
}

func parseFragmentationCapturePayloads(firstPayload uint8, payloadData []byte) ([]fragmentationCapturePayload, error) {
	payloads := make([]fragmentationCapturePayload, 0, 8)
	currentPayload := firstPayload
	offset := 0
	for currentPayload != 0 {
		if len(payloads) >= 256 {
			return nil, E.New("RFC 7383 capture payload count exceeds limit")
		}
		if len(payloadData)-offset < 4 {
			return nil, E.New("truncated RFC 7383 capture generic payload")
		}
		nextPayload := payloadData[offset]
		payloadLength := int(binary.BigEndian.Uint16(payloadData[offset+2 : offset+4]))
		if payloadLength < 4 || payloadLength > len(payloadData)-offset {
			return nil, E.New("invalid RFC 7383 capture generic payload length")
		}
		payloads = append(payloads, fragmentationCapturePayload{
			kind: currentPayload,
			body: append([]byte(nil), payloadData[offset+4:offset+payloadLength]...),
		})
		offset += payloadLength
		currentPayload = nextPayload
	}
	if offset != len(payloadData) {
		return nil, E.New("RFC 7383 capture payload chain has trailing data")
	}
	return payloads, nil
}

const (
	rekeyExchangeIKESAInit     = 34
	rekeyExchangeCreateChildSA = 36
	rekeyExchangeInformational = 37
	rekeyFlagInitiator         = 0x08
	rekeyFlagResponse          = 0x20
)

type rekeyIKEPair struct {
	initiator uint64
	responder uint64
}

type rekeyChildPair struct {
	inbound  uint32
	outbound uint32
}

type rekeySASnapshot struct {
	ike   rekeyIKEPair
	child rekeyChildPair
}

type rekeyOuterIKEPacket struct {
	index        int
	timestamp    time.Time
	source       netip.Addr
	destination  netip.Addr
	sourcePort   uint16
	destPort     uint16
	pair         rekeyIKEPair
	nextPayload  uint8
	exchangeType uint8
	flags        uint8
	messageID    uint32
}

type rekeyOuterESPPacket struct {
	index       int
	timestamp   time.Time
	source      netip.Addr
	destination netip.Addr
	spi         uint32
	sequence    uint32
}

type rekeyOuterCapture struct {
	ikePackets    []rekeyOuterIKEPacket
	espPackets    []rekeyOuterESPPacket
	packetCount   int
	ipv4Fragments int
	rawESP        int
}

type rekeyExchangeKey struct {
	pair                     rekeyIKEPair
	exchangeType             uint8
	messageID                uint32
	requestSource            netip.Addr
	requestDestination       netip.Addr
	requestOriginalInitiator bool
}

type rekeyOuterExchange struct {
	key           rekeyExchangeKey
	request       *rekeyOuterIKEPacket
	response      *rekeyOuterIKEPacket
	firstIndex    int
	lastIndex     int
	requestCount  int
	responseCount int
}

type rekeyTrafficPump struct {
	context          context.Context
	cancel           context.CancelFunc
	server           *ikev2.Server
	sessionAddress   netip.Addr
	clientAddress    netip.Addr
	serverAddress    netip.Addr
	replies          chan []byte
	errors           chan error
	answeredRequests atomic.Int64
	receivedReplies  atomic.Int64
}

type rekeyPingBurst struct {
	result   <-chan strongSwanCommandResult
	cancel   context.CancelFunc
	expected int
}

type rekeyCommand struct {
	result <-chan strongSwanCommandResult
	done   <-chan struct{}
	cancel context.CancelFunc
}

type rekeyXFRMState struct {
	source              string
	destination         string
	spi                 uint32
	reqid               uint32
	mode                string
	replayWindow        uint32
	aeadName            string
	aeadKey             []byte
	aeadICVBits         uint32
	encryptionName      string
	encryptionKey       []byte
	integrityName       string
	integrityKey        []byte
	integrityTruncation uint32
	encapType           string
	encapSource         uint16
	encapDest           uint16
	encapAddress        string
}

type focusedRekeyEnvironment struct {
	server        *ikev2.Server
	client        *strongSwanContainer
	pump          *rekeyTrafficPump
	clientAddress netip.Addr
}

type rekeySASnapshotEvidence struct {
	snapshot rekeySASnapshot
	raw      string
}

type rekeyResponseLossDirection uint8

const (
	rekeyResponseLossIncoming rekeyResponseLossDirection = iota + 1
	rekeyResponseLossOutgoing
)

type rekeyResponseLossKey struct {
	pair         rekeyIKEPair
	exchangeType uint8
	messageID    uint32
}

type rekeyResponseLossDatagram struct {
	order      uint64
	direction  rekeyResponseLossDirection
	packet     []byte
	ikePacket  fragmentationCaptureIKEPacket
	parsedIKE  bool
	parseError error
	dropped    bool
}

type rekeyResponseLossRecorder struct {
	access             sync.Mutex
	nextOrder          uint64
	targetExchangeType uint8
	targetMessageID    uint32
	targetMessageIDSet bool
	dropDirection      rekeyResponseLossDirection
	datagrams          []rekeyResponseLossDatagram
	droppedResponseKey rekeyResponseLossKey
	droppedResponseSet bool
	droppingResponse   bool
}

type rekeyResponseLossPacketConn struct {
	net.PacketConn
	recorder *rekeyResponseLossRecorder
}

func (c *rekeyResponseLossPacketConn) Upstream() any {
	return c.PacketConn
}

func startFocusedRekeyEnvironment(
	t *testing.T,
	nameSuffix string,
	templateName string,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	responseLossRecorder *rekeyResponseLossRecorder,
	timing ikev2.TimingOptions,
	espProposals []string,
) focusedRekeyEnvironment {
	t.Helper()
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	serverContext, cancelServer := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancelServer)
	var transport ikev2.ServerTransportOptions
	if responseLossRecorder != nil {
		transport = listenRekeyResponseLossServerTransport(t, responseLossRecorder)
	} else {
		transport = listenServerTransport(t)
	}
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Context:          serverContext,
		Timing:           timing,
		ESPProposals:     espProposals,
		LocalID:          "server.test",
		Certificate:      testPKI.serverCertificateChainPEM,
		Key:              testPKI.serverPrivateKeyPEM,
		Authentication:   ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Logger:           newTestLogger(t, "server"),
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create focused peer rekey server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close focused peer rekey server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start focused peer rekey server: %v", startError)
	}
	containerOptions := strongSwanContainerOptions{
		NameSuffix:   nameSuffix,
		TemplateName: templateName,
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: serverAddress.String() + "/32",
		},
		PKI: &testPKI,
	}
	if responseLossRecorder != nil && responseLossRecorder.dropDirection == rekeyResponseLossOutgoing {
		containerOptions.RetransmitTimeout = time.Second
	}
	strongSwanClient := startStrongSwanContainer(t, containerOptions)
	strongSwanClient.initiate(t)
	sessionAddress := establishRekeyTraffic(t, serverContext, server, strongSwanClient, clientAddress, serverAddress)
	pump := startRekeyTrafficPump(t, serverContext, server, sessionAddress, clientAddress, serverAddress)
	return focusedRekeyEnvironment{server: server, client: strongSwanClient, pump: pump, clientAddress: sessionAddress}
}

func listenRekeyResponseLossServerTransport(t *testing.T, recorder *rekeyResponseLossRecorder) ikev2.ServerTransportOptions {
	t.Helper()
	if recorder == nil ||
		(recorder.targetExchangeType != rekeyExchangeCreateChildSA && recorder.targetExchangeType != rekeyExchangeInformational) ||
		(recorder.dropDirection != rekeyResponseLossIncoming && recorder.dropDirection != rekeyResponseLossOutgoing) {
		t.Fatal("response-loss recorder requires a CREATE_CHILD_SA or INFORMATIONAL target")
	}
	ikePacketConn, nattPacketConn := listenHostServer(t)
	return ikev2.ServerTransportOptions{
		PacketConns: []ikev2.ServerPacketConn{
			{Conn: ikePacketConn},
			{
				Conn: &rekeyResponseLossPacketConn{
					PacketConn: nattPacketConn,
					recorder:   recorder,
				},
				NATTraversal: true,
			},
		},
	}
}

func (c *rekeyResponseLossPacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	ikePacket, parsedIKE, parseError := parseFragmentationDatagram(packet, true)
	recorded := rekeyResponseLossDatagram{
		direction:  rekeyResponseLossOutgoing,
		packet:     append([]byte(nil), packet...),
		ikePacket:  ikePacket,
		parsedIKE:  parsedIKE,
		parseError: parseError,
	}
	c.recorder.access.Lock()
	recorded.dropped = c.recorder.shouldDropResponseLocked(rekeyResponseLossOutgoing, ikePacket, parsedIKE, parseError)
	recorded.order = c.recorder.nextOrder
	c.recorder.nextOrder++
	c.recorder.datagrams = append(c.recorder.datagrams, recorded)
	c.recorder.access.Unlock()
	if recorded.dropped {
		return len(packet), nil
	}
	return c.PacketConn.WriteTo(packet, destination)
}

func (c *rekeyResponseLossPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	for {
		n, source, readError := c.PacketConn.ReadFrom(packet)
		if readError != nil {
			return n, source, readError
		}
		ikePacket, parsedIKE, parseError := parseFragmentationDatagram(packet[:n], true)
		recorded := rekeyResponseLossDatagram{
			direction:  rekeyResponseLossIncoming,
			packet:     append([]byte(nil), packet[:n]...),
			ikePacket:  ikePacket,
			parsedIKE:  parsedIKE,
			parseError: parseError,
		}
		c.recorder.access.Lock()
		recorded.dropped = c.recorder.shouldDropResponseLocked(rekeyResponseLossIncoming, ikePacket, parsedIKE, parseError)
		recorded.order = c.recorder.nextOrder
		c.recorder.nextOrder++
		c.recorder.datagrams = append(c.recorder.datagrams, recorded)
		c.recorder.access.Unlock()
		if !recorded.dropped {
			return n, source, nil
		}
	}
}

func (r *rekeyResponseLossRecorder) shouldDropResponseLocked(
	direction rekeyResponseLossDirection,
	ikePacket fragmentationCaptureIKEPacket,
	parsedIKE bool,
	parseError error,
) bool {
	if direction != r.dropDirection || !parsedIKE || parseError != nil ||
		ikePacket.exchangeType != r.targetExchangeType ||
		(r.targetMessageIDSet && ikePacket.messageID != r.targetMessageID) ||
		ikePacket.flags&rekeyFlagResponse == 0 ||
		(ikePacket.flags&rekeyFlagInitiator != 0) != (direction == rekeyResponseLossIncoming) {
		return false
	}
	responseKey := rekeyResponseLossKeyForIKEPacket(ikePacket)
	if !r.droppedResponseSet {
		r.droppedResponseKey = responseKey
		r.droppedResponseSet = true
		r.droppingResponse = true
	}
	if !r.droppingResponse || responseKey != r.droppedResponseKey {
		return false
	}
	if ikePacket.fragment == nil || ikePacket.fragment.number == ikePacket.fragment.total {
		r.droppingResponse = false
	}
	return true
}

func (r *rekeyResponseLossRecorder) snapshot() []rekeyResponseLossDatagram {
	r.access.Lock()
	defer r.access.Unlock()
	result := make([]rekeyResponseLossDatagram, len(r.datagrams))
	copy(result, r.datagrams)
	for datagramIndex := range result {
		result[datagramIndex].packet = append([]byte(nil), result[datagramIndex].packet...)
		result[datagramIndex].ikePacket.raw = append([]byte(nil), result[datagramIndex].ikePacket.raw...)
		if result[datagramIndex].ikePacket.fragment != nil {
			fragmentCopy := *result[datagramIndex].ikePacket.fragment
			result[datagramIndex].ikePacket.fragment = &fragmentCopy
		}
	}
	return result
}

func rekeyResponseLossKeyForIKEPacket(packet fragmentationCaptureIKEPacket) rekeyResponseLossKey {
	return rekeyResponseLossKey{
		pair: rekeyIKEPair{
			initiator: packet.initiatorSPI,
			responder: packet.responderSPI,
		},
		exchangeType: packet.exchangeType,
		messageID:    packet.messageID,
	}
}

func establishRekeyTraffic(
	t *testing.T,
	ctx context.Context,
	server *ikev2.Server,
	strongSwanClient *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) netip.Addr {
	t.Helper()
	clientPing := strongSwanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(ctx, 15*time.Second)
	requestPacket, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read initial rekey tunnel echo request: %v", readError)
	}
	request, _, _, parseError := parseICMPEchoPacket(requestPacket)
	if parseError != nil {
		t.Fatalf("parse initial rekey tunnel echo request: %v", parseError)
	}
	if request.reply || request.sourceAddress != clientAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected initial rekey tunnel echo request: %+v", request)
	}
	writeError := writeServerDataPacket(server, buildICMPEchoReply(t, requestPacket))
	if writeError != nil {
		t.Fatalf("write initial rekey tunnel echo reply: %v", writeError)
	}
	clientPing.wait(t)
	serverRequest := buildICMPEchoRequest(t, serverAddress, clientAddress, 0x7384, 1, []byte("rekey-initial-server-request"))
	writeError = writeServerDataPacket(server, serverRequest)
	if writeError != nil {
		t.Fatalf("write initial server rekey tunnel request: %v", writeError)
	}
	readContext, cancelRead = context.WithTimeout(ctx, 15*time.Second)
	serverReply, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read initial server rekey tunnel reply: %v", readError)
	}
	validationError := validateICMPEchoReply(serverRequest, serverReply)
	if validationError != nil {
		t.Fatalf("validate initial server rekey tunnel reply: %v", validationError)
	}
	return request.sourceAddress
}

func startRekeyTrafficPump(
	t *testing.T,
	parent context.Context,
	server *ikev2.Server,
	sessionAddress netip.Addr,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) *rekeyTrafficPump {
	t.Helper()
	pumpContext, cancelPump := context.WithCancel(parent)
	pump := &rekeyTrafficPump{
		context:        pumpContext,
		cancel:         cancelPump,
		server:         server,
		sessionAddress: sessionAddress,
		clientAddress:  clientAddress,
		serverAddress:  serverAddress,
		replies:        make(chan []byte, 16),
		errors:         make(chan error, 1),
	}
	t.Cleanup(cancelPump)
	go pump.run()
	return pump
}

func (p *rekeyTrafficPump) run() {
	for {
		packet, readError := readServerDataPacket(p.context, p.server)
		if readError != nil {
			if p.context.Err() == nil {
				p.reportError(E.Cause(readError, "read rekey continuity packet"))
			}
			return
		}
		echo, _, _, parseError := parseICMPEchoPacket(packet)
		if parseError != nil {
			p.reportError(E.Cause(parseError, "parse rekey continuity packet"))
			return
		}
		if echo.sourceAddress != p.sessionAddress {
			p.reportError(E.New("rekey continuity packet did not come from the client session: ", echo.sourceAddress, " != ", p.sessionAddress))
			return
		}
		if echo.sourceAddress == p.clientAddress && echo.destinationAddress == p.serverAddress && !echo.reply {
			reply := buildICMPEchoReplyBytes(packet)
			writeError := writeServerDataPacket(p.server, reply)
			if writeError != nil {
				p.reportError(E.Cause(writeError, "write rekey continuity client reply"))
				return
			}
			p.answeredRequests.Add(1)
			continue
		}
		if echo.sourceAddress == p.clientAddress && echo.destinationAddress == p.serverAddress && echo.reply {
			p.receivedReplies.Add(1)
			select {
			case p.replies <- packet:
			case <-p.context.Done():
				return
			}
			continue
		}
		p.reportError(E.New("unexpected rekey continuity packet direction"))
		return
	}
}

func buildICMPEchoReplyBytes(request []byte) []byte {
	reply := append([]byte(nil), request...)
	ipHeaderLength := int(reply[0]&0x0f) * 4
	reply[ipHeaderLength] = 0
	copy(reply[12:16], request[16:20])
	copy(reply[16:20], request[12:16])
	reply[10] = 0
	reply[11] = 0
	binary.BigEndian.PutUint16(reply[10:12], internetChecksum(reply[:ipHeaderLength]))
	reply[ipHeaderLength+2] = 0
	reply[ipHeaderLength+3] = 0
	binary.BigEndian.PutUint16(reply[ipHeaderLength+2:ipHeaderLength+4], internetChecksum(reply[ipHeaderLength:]))
	return reply
}

func (p *rekeyTrafficPump) reportError(err error) {
	select {
	case p.errors <- err:
	default:
	}
}

func (p *rekeyTrafficPump) assertHealthy(t *testing.T) {
	t.Helper()
	select {
	case pumpError := <-p.errors:
		t.Fatalf("rekey traffic pump failed: %v", pumpError)
	default:
	}
}

func (p *rekeyTrafficPump) exchangeServerEcho(t *testing.T, identifier uint16, sequence uint16) {
	t.Helper()
	p.assertHealthy(t)
	request := buildICMPEchoRequest(t, p.serverAddress, p.clientAddress, identifier, sequence, []byte("rekey-continuity"))
	started := time.Now()
	for attempt := 1; attempt <= 5; attempt++ {
		if attempt > 1 {
			t.Logf("rekey continuity echo %04x/%d got no reply within %s, sending attempt %d", identifier, sequence, time.Since(started).Round(time.Millisecond), attempt)
		}
		writeError := writeServerDataPacket(p.server, request)
		if writeError != nil {
			t.Fatalf("write rekey continuity echo %04x/%d: %v", identifier, sequence, writeError)
		}
		timer := time.NewTimer(time.Second)
	waitReply:
		for {
			select {
			case reply := <-p.replies:
				validationError := validateICMPEchoReply(request, reply)
				if validationError == nil {
					timer.Stop()
					return
				}
				replyEcho, _, _, parseError := parseICMPEchoPacket(reply)
				if parseError != nil || replyEcho.identifier == identifier && replyEcho.sequence == sequence {
					timer.Stop()
					t.Fatalf("invalid reply to rekey continuity echo %04x/%d: %v", identifier, sequence, validationError)
				}
				t.Logf("discard late rekey continuity reply %04x/%d while waiting for %04x/%d", replyEcho.identifier, replyEcho.sequence, identifier, sequence)
			case pumpError := <-p.errors:
				timer.Stop()
				t.Fatalf("rekey traffic pump failed: %v", pumpError)
			case <-timer.C:
				break waitReply
			}
		}
	}
	t.Fatalf("no reply to rekey continuity echo %04x/%d after 5 attempts over %s; client requests answered=%d, server echo replies received=%d",
		identifier, sequence, time.Since(started).Round(time.Millisecond), p.answeredRequests.Load(), p.receivedReplies.Load())
}

func exerciseStableRekeyTraffic(
	t *testing.T,
	pump *rekeyTrafficPump,
	client *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	identifier uint16,
) {
	t.Helper()
	clientPing := startRekeyPingBurst(t, client, clientAddress, serverAddress, 5)
	for sequence := uint16(1); sequence <= 3; sequence++ {
		pump.exchangeServerEcho(t, identifier, sequence)
		time.Sleep(15 * time.Millisecond)
	}
	clientPing.wait(t)
	pump.assertHealthy(t)
}

func startRekeyPingBurst(
	t *testing.T,
	client *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	count int,
) *rekeyPingBurst {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	command := exec.CommandContext(ctx,
		"docker", "exec", client.name,
		"ping", "-n", "-c", strconv.Itoa(count), "-i", "0.02", "-W", "5",
		"-I", clientAddress.String(), serverAddress.String(),
	)
	var commandOutput bytes.Buffer
	command.Stdout = &commandOutput
	command.Stderr = &commandOutput
	resultChannel := make(chan strongSwanCommandResult, 1)
	startError := command.Start()
	if startError != nil {
		cancel()
		t.Fatalf("start rekey continuity ping: %v", startError)
	}
	go func() {
		waitError := command.Wait()
		resultChannel <- strongSwanCommandResult{output: commandOutput.String(), err: waitError}
	}()
	return &rekeyPingBurst{result: resultChannel, cancel: cancel, expected: count}
}

func (p *rekeyPingBurst) wait(t *testing.T) {
	t.Helper()
	defer p.cancel()
	result := <-p.result
	if result.err != nil {
		t.Fatalf("strongSwan rekey continuity ping failed: %v\n%s", result.err, result.output)
	}
	expectedText := strconv.Itoa(p.expected) + " received"
	if strings.Contains(result.output, expectedText) {
		return
	}
	if p.expected > 1 {
		minimumText := strconv.Itoa(p.expected-1) + " received"
		if strings.Contains(result.output, minimumText) {
			t.Logf("strongSwan rekey continuity ping tolerated one lost reply:\n%s", result.output)
			return
		}
	}
	t.Fatalf("strongSwan rekey continuity ping lost more than one reply; expected at least %d received:\n%s", p.expected-1, result.output)
}

func exerciseStrongSwanRekeyWithTraffic(
	t *testing.T,
	pump *rekeyTrafficPump,
	client *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	selector string,
	name string,
	identifier uint16,
) {
	t.Helper()
	clientPing := startRekeyPingBurst(t, client, clientAddress, serverAddress, 30)
	pump.exchangeServerEcho(t, identifier, 1)
	rekey := startStrongSwanRekey(t, client, selector, name)
	sequence := uint16(2)
	for trailing := 0; trailing < 10; sequence++ {
		select {
		case <-rekey.done:
			trailing++
		default:
		}
		pump.exchangeServerEcho(t, identifier, sequence)
		time.Sleep(15 * time.Millisecond)
	}
	rekey.wait(t)
	clientPing.wait(t)
	pump.assertHealthy(t)
}

func startStrongSwanRekey(t *testing.T, client *strongSwanContainer, selector string, name string) *rekeyCommand {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	command := exec.CommandContext(ctx, "docker", "exec", client.name, "swanctl", "--rekey", selector, name)
	var commandOutput bytes.Buffer
	command.Stdout = &commandOutput
	command.Stderr = &commandOutput
	resultChannel := make(chan strongSwanCommandResult, 1)
	doneChannel := make(chan struct{})
	startError := command.Start()
	if startError != nil {
		cancel()
		t.Fatalf("start strongSwan rekey %s %s: %v", selector, name, startError)
	}
	go func() {
		waitError := command.Wait()
		resultChannel <- strongSwanCommandResult{output: commandOutput.String(), err: waitError}
		close(doneChannel)
	}()
	return &rekeyCommand{result: resultChannel, done: doneChannel, cancel: cancel}
}

func (r *rekeyCommand) wait(t *testing.T) {
	t.Helper()
	defer r.cancel()
	result := <-r.result
	if result.err != nil {
		t.Fatalf("strongSwan rekey command failed: %v\n%s", result.err, result.output)
	}
	if !strings.Contains(result.output, "rekey completed successfully") {
		t.Fatalf("strongSwan did not accept the rekey command: %s", strings.TrimSpace(result.output))
	}
}

func readRekeyStrongSwanLog(t *testing.T, client *strongSwanContainer) string {
	t.Helper()
	output, readError := os.ReadFile(client.daemonLogPath)
	if readError != nil {
		t.Fatalf("read strongSwan rekey daemon file log: %v", readError)
	}
	return string(output)
}

func rekeyStrongSwanLogIncrement(t *testing.T, before string, after string) string {
	t.Helper()
	if !strings.HasPrefix(after, before) {
		t.Fatal("strongSwan rekey daemon log changed before the captured operation boundary")
	}
	increment := after[len(before):]
	if strings.TrimSpace(increment) == "" {
		t.Fatal("strongSwan rekey daemon log has no operation increment")
	}
	return increment
}

func waitForSingleRekeySASnapshotEvidence(
	t *testing.T,
	client *strongSwanContainer,
	accept func(rekeySASnapshot) bool,
) rekeySASnapshotEvidence {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var lastError error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		output, listError := runDockerCommand(ctx, "exec", client.name, "swanctl", "--list-sas", "--raw")
		cancel()
		if listError == nil {
			var snapshot rekeySASnapshot
			snapshot, lastError = parseSingleRekeySASnapshot(output)
			if lastError == nil && accept(snapshot) {
				return rekeySASnapshotEvidence{snapshot: snapshot, raw: output}
			}
			if lastError == nil {
				lastError = E.New(
					"last strongSwan snapshot was not accepted: IKE ",
					fmt.Sprintf("%016x/%016x", snapshot.ike.initiator, snapshot.ike.responder),
					" Child ",
					fmt.Sprintf("%08x/%08x", snapshot.child.inbound, snapshot.child.outbound),
				)
			}
		} else {
			lastError = listError
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("wait for a single accepted strongSwan rekey SA snapshot: %v", lastError)
	return rekeySASnapshotEvidence{}
}

func parseSingleRekeySASnapshot(output string) (rekeySASnapshot, error) {
	initiatorValues := rekeyRawFieldValues(output, "initiator-spi")
	responderValues := rekeyRawFieldValues(output, "responder-spi")
	inboundValues := rekeyRawFieldValues(output, "spi-in")
	outboundValues := rekeyRawFieldValues(output, "spi-out")
	if len(initiatorValues) != 1 || len(responderValues) != 1 || len(inboundValues) != 1 || len(outboundValues) != 1 {
		return rekeySASnapshot{}, E.New("raw SA snapshot is not a single IKE/Child SA: IKE ", len(initiatorValues), "/", len(responderValues), ", Child ", len(inboundValues), "/", len(outboundValues))
	}
	initiatorSPI, parseError := parseRekeyHexUint64(initiatorValues[0], 64)
	if parseError != nil {
		return rekeySASnapshot{}, E.Cause(parseError, "parse raw initiator SPI")
	}
	responderSPI, parseError := parseRekeyHexUint64(responderValues[0], 64)
	if parseError != nil {
		return rekeySASnapshot{}, E.Cause(parseError, "parse raw responder SPI")
	}
	inboundSPI, parseError := parseRekeyHexUint64(inboundValues[0], 32)
	if parseError != nil {
		return rekeySASnapshot{}, E.Cause(parseError, "parse raw inbound Child SPI")
	}
	outboundSPI, parseError := parseRekeyHexUint64(outboundValues[0], 32)
	if parseError != nil {
		return rekeySASnapshot{}, E.Cause(parseError, "parse raw outbound Child SPI")
	}
	if initiatorSPI == 0 || responderSPI == 0 || inboundSPI == 0 || outboundSPI == 0 {
		return rekeySASnapshot{}, E.New("raw SA snapshot contains a zero SPI")
	}
	return rekeySASnapshot{
		ike: rekeyIKEPair{initiator: initiatorSPI, responder: responderSPI},
		child: rekeyChildPair{
			inbound:  uint32(inboundSPI),
			outbound: uint32(outboundSPI),
		},
	}, nil
}

func rekeyRawFieldValues(output string, field string) []string {
	normalized := strings.NewReplacer("{", " ", "}", " ", "[", " ", "]", " ").Replace(output)
	prefix := field + "="
	values := make([]string, 0, 2)
	for token := range strings.FieldsSeq(normalized) {
		value, found := strings.CutPrefix(token, prefix)
		if found {
			values = append(values, value)
		}
	}
	return values
}

func assertRekeyRawIKEAlgorithm(t *testing.T, output string, expectedEncryption string, expectedIntegrity string) {
	t.Helper()
	encryptionValues := rekeyRawFieldValues(output, "encr-alg")
	if len(encryptionValues) < 2 || encryptionValues[0] != expectedEncryption {
		t.Fatalf("raw strongSwan IKE encryption does not start with %s: %v", expectedEncryption, encryptionValues)
	}
	keySizeValues := rekeyRawFieldValues(output, "encr-keysize")
	if len(keySizeValues) < 2 || keySizeValues[0] != "128" {
		t.Fatalf("raw strongSwan IKE encryption is not 128-bit: %v", keySizeValues)
	}
	integrityValues := rekeyRawFieldValues(output, "integ-alg")
	if expectedIntegrity == "" {
		if len(integrityValues) != 0 {
			t.Fatalf("raw strongSwan AEAD IKE unexpectedly has integrity transforms: %v", integrityValues)
		}
		return
	}
	if len(integrityValues) != 1 || integrityValues[0] != expectedIntegrity {
		t.Fatalf("raw strongSwan IKE integrity is not %s: %v", expectedIntegrity, integrityValues)
	}
}

func assertRekeyRawChildAlgorithm(t *testing.T, output string, expectedEncryption string, expectedIntegrity string) {
	t.Helper()
	assertRekeyRawChildEncryption(t, output, expectedEncryption)
	integrityValues := rekeyRawFieldValues(output, "integ-alg")
	if expectedIntegrity == "" {
		if len(integrityValues) != 0 {
			t.Fatalf("raw strongSwan AEAD Child unexpectedly has integrity transforms: %v", integrityValues)
		}
		return
	}
	if len(integrityValues) != 1 || integrityValues[0] != expectedIntegrity {
		t.Fatalf("raw strongSwan Child integrity is not %s: %v", expectedIntegrity, integrityValues)
	}
}

func assertRekeyRawChildEncryption(t *testing.T, output string, expectedEncryption string) {
	t.Helper()
	encryptionValues := rekeyRawFieldValues(output, "encr-alg")
	if len(encryptionValues) < 2 || encryptionValues[len(encryptionValues)-1] != expectedEncryption {
		t.Fatalf("raw strongSwan Child encryption does not end in %s: %v", expectedEncryption, encryptionValues)
	}
	keySizeValues := rekeyRawFieldValues(output, "encr-keysize")
	if len(keySizeValues) < 2 || keySizeValues[len(keySizeValues)-1] != "128" {
		t.Fatalf("raw strongSwan Child encryption is not 128-bit: %v", keySizeValues)
	}
}

func parseRekeyHexUint64(value string, bits int) (uint64, error) {
	value = strings.TrimPrefix(strings.TrimPrefix(value, "0x"), "0X")
	parsed, parseError := strconv.ParseUint(value, 16, bits)
	if parseError != nil {
		return 0, parseError
	}
	return parsed, nil
}

func waitForRekeyXFRMStateEvidence(t *testing.T, client *strongSwanContainer, expected rekeyChildPair) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var lastSPIs []uint32
	var lastError error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		output, listError := runDockerCommand(ctx, "exec", client.name, "ip", "xfrm", "state", "list", "nokeys")
		cancel()
		if listError == nil {
			lastSPIs, lastError = parseRekeyXFRMSPIs(output)
			if lastError == nil && sameRekeySPISet(lastSPIs, []uint32{expected.inbound, expected.outbound}) {
				return output
			}
		} else {
			lastError = listError
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("wait for old Child XFRM states to disappear: current SPIs=%08x error=%v", lastSPIs, lastError)
	return ""
}

func parseRekeyXFRMSPIs(output string) ([]uint32, error) {
	fields := strings.Fields(output)
	spis := make([]uint32, 0, 4)
	for fieldIndex := 0; fieldIndex+3 < len(fields); fieldIndex++ {
		if fields[fieldIndex] != "proto" || fields[fieldIndex+1] != "esp" || fields[fieldIndex+2] != "spi" {
			continue
		}
		value := fields[fieldIndex+3]
		if parenthesis := strings.IndexByte(value, '('); parenthesis >= 0 {
			value = value[:parenthesis]
		}
		spi, parseError := parseRekeyHexUint64(value, 32)
		if parseError != nil {
			return nil, E.Cause(parseError, "parse XFRM ESP SPI")
		}
		spis = append(spis, uint32(spi))
	}
	if len(spis) == 0 {
		return nil, E.New("XFRM state has no ESP SPI")
	}
	return spis, nil
}

func sameRekeySPISet(left []uint32, right []uint32) bool {
	if len(left) != len(right) {
		return false
	}
	leftCopy := slices.Clone(left)
	rightCopy := slices.Clone(right)
	slices.Sort(leftCopy)
	slices.Sort(rightCopy)
	return slices.Equal(leftCopy, rightCopy)
}

func parseRekeyXFRMStates(output []byte) ([]rekeyXFRMState, error) {
	lines := bytes.Split(output, []byte{'\n'})
	states := make([]rekeyXFRMState, 0, 4)
	var current *rekeyXFRMState
	for lineIndex := range lines {
		fields := bytes.Fields(lines[lineIndex])
		if len(fields) == 0 {
			continue
		}
		if bytes.Equal(fields[0], []byte("src")) && len(fields) >= 4 && bytes.Equal(fields[2], []byte("dst")) {
			states = append(states, rekeyXFRMState{source: string(fields[1]), destination: string(fields[3])})
			current = &states[len(states)-1]
			continue
		}
		if current == nil {
			continue
		}
		if bytes.Equal(fields[0], []byte("proto")) {
			if len(fields) < 8 || !bytes.Equal(fields[1], []byte("esp")) || !bytes.Equal(fields[2], []byte("spi")) {
				continue
			}
			spiValue := fields[3]
			if parenthesis := bytes.IndexByte(spiValue, '('); parenthesis >= 0 {
				spiValue = spiValue[:parenthesis]
			}
			spi, parseError := strconv.ParseUint(strings.TrimPrefix(string(spiValue), "0x"), 16, 32)
			if parseError != nil {
				return nil, E.Cause(parseError, "parse full XFRM state SPI")
			}
			current.spi = uint32(spi)
			for fieldIndex := 4; fieldIndex+1 < len(fields); fieldIndex++ {
				switch string(fields[fieldIndex]) {
				case "reqid":
					reqidValue := fields[fieldIndex+1]
					if parenthesis := bytes.IndexByte(reqidValue, '('); parenthesis >= 0 {
						reqidValue = reqidValue[:parenthesis]
					}
					reqid, reqidError := strconv.ParseUint(string(reqidValue), 10, 32)
					if reqidError != nil {
						return nil, E.Cause(reqidError, "parse full XFRM state reqid")
					}
					current.reqid = uint32(reqid)
				case "mode":
					current.mode = string(fields[fieldIndex+1])
				}
			}
			continue
		}
		if bytes.Equal(fields[0], []byte("replay-window")) && len(fields) >= 2 {
			replayWindow, parseError := strconv.ParseUint(string(fields[1]), 10, 32)
			if parseError != nil {
				return nil, E.Cause(parseError, "parse full XFRM replay window")
			}
			current.replayWindow = uint32(replayWindow)
			continue
		}
		if bytes.Equal(fields[0], []byte("aead")) && len(fields) >= 4 {
			current.aeadName = string(fields[1])
			encodedKey := bytes.TrimPrefix(fields[2], []byte("0x"))
			key := make([]byte, hex.DecodedLen(len(encodedKey)))
			decodedLength, decodeError := hex.Decode(key, encodedKey)
			if decodeError != nil {
				return nil, E.Cause(decodeError, "decode in-memory XFRM AEAD key")
			}
			current.aeadKey = key[:decodedLength]
			icvBits, parseError := strconv.ParseUint(string(fields[len(fields)-1]), 10, 32)
			if parseError != nil {
				return nil, E.Cause(parseError, "parse full XFRM AEAD ICV length")
			}
			current.aeadICVBits = uint32(icvBits)
			continue
		}
		if bytes.Equal(fields[0], []byte("enc")) && len(fields) >= 3 {
			current.encryptionName = string(fields[1])
			encodedKey := bytes.TrimPrefix(fields[2], []byte("0x"))
			key := make([]byte, hex.DecodedLen(len(encodedKey)))
			decodedLength, decodeError := hex.Decode(key, encodedKey)
			if decodeError != nil {
				return nil, E.Cause(decodeError, "decode in-memory XFRM encryption key")
			}
			current.encryptionKey = key[:decodedLength]
			continue
		}
		if bytes.Equal(fields[0], []byte("auth-trunc")) && len(fields) >= 4 {
			current.integrityName = string(fields[1])
			encodedKey := bytes.TrimPrefix(fields[2], []byte("0x"))
			key := make([]byte, hex.DecodedLen(len(encodedKey)))
			decodedLength, decodeError := hex.Decode(key, encodedKey)
			if decodeError != nil {
				return nil, E.Cause(decodeError, "decode in-memory XFRM integrity key")
			}
			current.integrityKey = key[:decodedLength]
			truncation, parseError := strconv.ParseUint(string(fields[len(fields)-1]), 10, 32)
			if parseError != nil {
				return nil, E.Cause(parseError, "parse full XFRM integrity truncation")
			}
			current.integrityTruncation = uint32(truncation)
			continue
		}
		if bytes.Equal(fields[0], []byte("encap")) && len(fields) >= 9 {
			current.encapType = string(fields[2])
			encapSource, sourceError := strconv.ParseUint(string(fields[4]), 10, 16)
			if sourceError != nil {
				return nil, E.Cause(sourceError, "parse full XFRM encap source port")
			}
			encapDestination, destinationError := strconv.ParseUint(string(fields[6]), 10, 16)
			if destinationError != nil {
				return nil, E.Cause(destinationError, "parse full XFRM encap destination port")
			}
			current.encapSource = uint16(encapSource)
			current.encapDest = uint16(encapDestination)
			current.encapAddress = string(fields[8])
		}
	}
	for stateIndex := range states {
		state := states[stateIndex]
		if state.spi == 0 || state.source == "" || state.destination == "" || state.reqid == 0 || state.mode == "" {
			return nil, E.New("full XFRM state is missing non-secret identity fields")
		}
		hasAEAD := state.aeadName != "" && len(state.aeadKey) != 0 && state.aeadICVBits != 0
		hasEncryptionAndIntegrity := state.encryptionName != "" && len(state.encryptionKey) != 0 &&
			state.integrityName != "" && len(state.integrityKey) != 0 && state.integrityTruncation != 0
		if hasAEAD == hasEncryptionAndIntegrity {
			return nil, E.New("full XFRM state does not contain exactly one complete AEAD or encryption/integrity suite")
		}
	}
	return states, nil
}

func readRekeyOuterCapture(path string) (rekeyOuterCapture, error) {
	captureData, readError := os.ReadFile(path)
	if readError != nil {
		return rekeyOuterCapture{}, E.Cause(readError, "read rekey pcap")
	}
	if len(captureData) < 24 {
		return rekeyOuterCapture{}, E.New("truncated rekey pcap global header")
	}
	var byteOrder binary.ByteOrder
	nanosecondTimestamps := false
	switch {
	case bytes.Equal(captureData[0:4], []byte{0xd4, 0xc3, 0xb2, 0xa1}):
		byteOrder = binary.LittleEndian
	case bytes.Equal(captureData[0:4], []byte{0x4d, 0x3c, 0xb2, 0xa1}):
		byteOrder = binary.LittleEndian
		nanosecondTimestamps = true
	case bytes.Equal(captureData[0:4], []byte{0xa1, 0xb2, 0xc3, 0xd4}):
		byteOrder = binary.BigEndian
	case bytes.Equal(captureData[0:4], []byte{0xa1, 0xb2, 0x3c, 0x4d}):
		byteOrder = binary.BigEndian
		nanosecondTimestamps = true
	default:
		return rekeyOuterCapture{}, E.New("unknown rekey pcap byte order")
	}
	if byteOrder.Uint32(captureData[20:24]) != 1 {
		return rekeyOuterCapture{}, E.New("rekey pcap is not Ethernet")
	}
	var capture rekeyOuterCapture
	serverPorts := captureHostServerPorts(path)
	offset := 24
	for offset < len(captureData) {
		if len(captureData)-offset < 16 {
			return rekeyOuterCapture{}, E.New("truncated rekey pcap packet header")
		}
		seconds := int64(byteOrder.Uint32(captureData[offset : offset+4]))
		fraction := int64(byteOrder.Uint32(captureData[offset+4 : offset+8]))
		if !nanosecondTimestamps {
			fraction *= int64(time.Microsecond)
		}
		timestamp := time.Unix(seconds, fraction)
		capturedLength := int(byteOrder.Uint32(captureData[offset+8 : offset+12]))
		offset += 16
		if capturedLength < 0 || capturedLength > len(captureData)-offset {
			return rekeyOuterCapture{}, E.New("truncated rekey pcap packet data")
		}
		inspectError := inspectRekeyEthernetPacket(captureData[offset:offset+capturedLength], timestamp, serverPorts, &capture)
		if inspectError != nil {
			return rekeyOuterCapture{}, inspectError
		}
		offset += capturedLength
		capture.packetCount++
	}
	return capture, nil
}

func inspectRekeyEthernetPacket(packet []byte, timestamp time.Time, serverPorts hostServerPorts, capture *rekeyOuterCapture) error {
	if len(packet) < 14 {
		return nil
	}
	ipOffset := 14
	etherType := binary.BigEndian.Uint16(packet[12:14])
	if etherType == 0x8100 || etherType == 0x88a8 {
		if len(packet) < 18 {
			return nil
		}
		etherType = binary.BigEndian.Uint16(packet[16:18])
		ipOffset = 18
	}
	if etherType != 0x0800 || len(packet) < ipOffset+20 || packet[ipOffset]>>4 != 4 {
		return nil
	}
	ipHeaderLength := int(packet[ipOffset]&0x0f) * 4
	if ipHeaderLength < 20 || len(packet) < ipOffset+ipHeaderLength {
		return E.New("invalid rekey capture IPv4 header")
	}
	ipPacketLength := int(binary.BigEndian.Uint16(packet[ipOffset+2 : ipOffset+4]))
	if ipPacketLength < ipHeaderLength || ipOffset+ipPacketLength > len(packet) {
		return E.New("invalid rekey capture IPv4 length")
	}
	fragmentField := binary.BigEndian.Uint16(packet[ipOffset+6 : ipOffset+8])
	if fragmentField&0x3fff != 0 {
		capture.ipv4Fragments++
		return nil
	}
	protocol := packet[ipOffset+9]
	if protocol == 50 {
		capture.rawESP++
		return nil
	}
	if protocol != 17 || ipPacketLength < ipHeaderLength+8 {
		return nil
	}
	var sourceBytes [4]byte
	var destinationBytes [4]byte
	copy(sourceBytes[:], packet[ipOffset+12:ipOffset+16])
	copy(destinationBytes[:], packet[ipOffset+16:ipOffset+20])
	sourceAddress := netip.AddrFrom4(sourceBytes)
	destinationAddress := netip.AddrFrom4(destinationBytes)
	udpOffset := ipOffset + ipHeaderLength
	udpLength := int(binary.BigEndian.Uint16(packet[udpOffset+4 : udpOffset+6]))
	if udpLength < 8 || udpOffset+udpLength > ipOffset+ipPacketLength {
		return E.New("invalid rekey capture UDP length")
	}
	sourcePort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset:udpOffset+2]), serverPorts)
	destinationPort := containerCapturePort(binary.BigEndian.Uint16(packet[udpOffset+2:udpOffset+4]), serverPorts)
	udpPayload := packet[udpOffset+8 : udpOffset+udpLength]
	ikeData := udpPayload
	if sourcePort == 4500 || destinationPort == 4500 {
		if len(udpPayload) < 4 || binary.BigEndian.Uint32(udpPayload[:4]) != 0 {
			if len(udpPayload) >= 8 {
				capture.espPackets = append(capture.espPackets, rekeyOuterESPPacket{
					index:       capture.packetCount,
					timestamp:   timestamp,
					source:      sourceAddress,
					destination: destinationAddress,
					spi:         binary.BigEndian.Uint32(udpPayload[:4]),
					sequence:    binary.BigEndian.Uint32(udpPayload[4:8]),
				})
			}
			return nil
		}
		ikeData = udpPayload[4:]
	} else if sourcePort != 500 && destinationPort != 500 {
		return nil
	}
	if len(ikeData) < 28 {
		return E.New("truncated rekey capture IKE header")
	}
	messageLength := int(binary.BigEndian.Uint32(ikeData[24:28]))
	if messageLength != len(ikeData) {
		return E.New("rekey capture IKE length mismatch")
	}
	capture.ikePackets = append(capture.ikePackets, rekeyOuterIKEPacket{
		index:       capture.packetCount,
		timestamp:   timestamp,
		source:      sourceAddress,
		destination: destinationAddress,
		sourcePort:  sourcePort,
		destPort:    destinationPort,
		pair: rekeyIKEPair{
			initiator: binary.BigEndian.Uint64(ikeData[:8]),
			responder: binary.BigEndian.Uint64(ikeData[8:16]),
		},
		nextPayload:  ikeData[16],
		exchangeType: ikeData[18],
		flags:        ikeData[19],
		messageID:    binary.BigEndian.Uint32(ikeData[20:24]),
	})
	return nil
}

func waitForLocalRekeyResponseLossCompletion(t *testing.T, recorder *rekeyResponseLossRecorder) {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	lastRequestRounds := 0
	lastResponseRounds := 0
	for time.Now().Before(deadline) {
		datagrams := recorder.snapshot()
		var responseKey rekeyResponseLossKey
		responseKeySet := false
		for datagramIndex := range datagrams {
			if datagrams[datagramIndex].dropped {
				responseKey = rekeyResponseLossKeyForIKEPacket(datagrams[datagramIndex].ikePacket)
				responseKeySet = true
				break
			}
		}
		if responseKeySet {
			requestGroups, requestGroupError := buildRekeyResponseLossGroups(
				datagrams,
				rekeyResponseLossOutgoing,
				responseKey,
				false,
			)
			responseGroups, responseGroupError := buildRekeyResponseLossGroups(
				datagrams,
				rekeyResponseLossIncoming,
				responseKey,
				true,
			)
			lastRequestRounds = len(requestGroups)
			lastResponseRounds = len(responseGroups)
			if requestGroupError == nil && responseGroupError == nil && len(requestGroups) >= 2 && len(responseGroups) >= 2 {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf(
		"time out waiting for local rekey response-loss retransmission: request-rounds=%d response-rounds=%d",
		lastRequestRounds,
		lastResponseRounds,
	)
}

func assertLocalRekeyRequestAfterResponseLoss(t *testing.T, datagrams []rekeyResponseLossDatagram, expectedExchangeType uint8) {
	t.Helper()
	exchangeName := rekeyExchangeTypeName(expectedExchangeType)
	for datagramIndex := range datagrams {
		if datagrams[datagramIndex].order != uint64(datagramIndex) {
			t.Fatalf(
				"local-response-loss recorder lost global order at datagram %d: recorded=%d",
				datagramIndex,
				datagrams[datagramIndex].order,
			)
		}
	}
	var responseKey rekeyResponseLossKey
	responseKeySet := false
	droppedCount := 0
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if datagram.parsedIKE && datagram.parseError != nil {
			t.Fatalf("parse local-response-loss PacketConn datagram: %v", datagram.parseError)
		}
		if !datagram.dropped {
			continue
		}
		droppedCount++
		if !datagram.parsedIKE || datagram.direction != rekeyResponseLossIncoming ||
			datagram.ikePacket.exchangeType != expectedExchangeType ||
			datagram.ikePacket.flags&rekeyFlagResponse == 0 ||
			datagram.ikePacket.flags&rekeyFlagInitiator == 0 {
			t.Fatalf("local-response-loss PacketConn dropped a datagram other than a strongSwan %s response", exchangeName)
		}
		candidateKey := rekeyResponseLossKeyForIKEPacket(datagram.ikePacket)
		if !responseKeySet {
			responseKey = candidateKey
			responseKeySet = true
		} else if candidateKey != responseKey {
			t.Fatal("local-response-loss PacketConn dropped more than one logical response")
		}
	}
	if !responseKeySet || droppedCount == 0 {
		t.Fatalf("local-response-loss PacketConn did not drop a strongSwan %s response", exchangeName)
	}
	requestGroups, requestGroupError := buildRekeyResponseLossGroups(
		datagrams,
		rekeyResponseLossOutgoing,
		responseKey,
		false,
	)
	if requestGroupError != nil {
		t.Fatalf("build Go %s request retransmission groups: %v", exchangeName, requestGroupError)
	}
	responseGroups, responseGroupError := buildRekeyResponseLossGroups(
		datagrams,
		rekeyResponseLossIncoming,
		responseKey,
		true,
	)
	if responseGroupError != nil {
		t.Fatalf("build strongSwan %s response retransmission groups: %v", exchangeName, responseGroupError)
	}
	if len(requestGroups) < 2 {
		t.Fatalf("Go sent %d %s request rounds for MID %d, expected a retransmission", len(requestGroups), exchangeName, responseKey.messageID)
	}
	if len(responseGroups) < 2 {
		t.Fatalf("strongSwan emitted %d %s response rounds for MID %d, expected cached retransmission", len(responseGroups), exchangeName, responseKey.messageID)
	}
	if !sameRekeyResponseLossGroup(requestGroups[0], requestGroups[1]) {
		t.Fatalf("Go %s request group changed bytes across same-MID retransmission", exchangeName)
	}
	if !sameRekeyResponseLossGroup(responseGroups[0], responseGroups[1]) {
		t.Fatalf("strongSwan cached %s response group changed bytes across retransmission", exchangeName)
	}
	assertLocalRekeyResponseLossRoundOrder(
		t,
		exchangeName,
		requestGroups[0],
		responseGroups[0],
		requestGroups[1],
		responseGroups[1],
	)
	for groupIndex := range requestGroups {
		for packetIndex := range requestGroups[groupIndex] {
			flags := requestGroups[groupIndex][packetIndex].ikePacket.flags
			if flags&rekeyFlagResponse != 0 || flags&rekeyFlagInitiator != 0 {
				t.Fatalf("Go %s retransmission group has invalid request flags %02x", exchangeName, flags)
			}
		}
	}
	for packetIndex := range responseGroups[0] {
		if !responseGroups[0][packetIndex].dropped {
			t.Fatalf("first strongSwan %s response group was only partially dropped", exchangeName)
		}
	}
	for groupIndex := 1; groupIndex < len(responseGroups); groupIndex++ {
		for packetIndex := range responseGroups[groupIndex] {
			if responseGroups[groupIndex][packetIndex].dropped {
				t.Fatalf("cached strongSwan %s response round %d was dropped", exchangeName, groupIndex)
			}
		}
	}
}

func assertLocalRekeyResponseLossRoundOrder(
	t *testing.T,
	exchangeName string,
	requestRoundZero []rekeyResponseLossDatagram,
	responseRoundZero []rekeyResponseLossDatagram,
	requestRoundOne []rekeyResponseLossDatagram,
	responseRoundOne []rekeyResponseLossDatagram,
) {
	t.Helper()
	groups := [][]rekeyResponseLossDatagram{
		requestRoundZero,
		responseRoundZero,
		requestRoundOne,
		responseRoundOne,
	}
	groupNames := []string{"Go request round 0", "peer response round 0", "Go request round 1", "peer response round 1"}
	for groupIndex := range groups {
		group := groups[groupIndex]
		if len(group) == 0 {
			t.Fatalf("%s %s is empty", exchangeName, groupNames[groupIndex])
		}
		for packetIndex := 1; packetIndex < len(group); packetIndex++ {
			if group[packetIndex-1].order >= group[packetIndex].order {
				t.Fatalf("%s %s does not preserve packet order", exchangeName, groupNames[groupIndex])
			}
		}
		if groupIndex > 0 {
			previousGroup := groups[groupIndex-1]
			if previousGroup[len(previousGroup)-1].order >= group[0].order {
				t.Fatalf(
					"%s response-loss rounds are not strictly ordered at %s -> %s",
					exchangeName,
					groupNames[groupIndex-1],
					groupNames[groupIndex],
				)
			}
		}
	}
}

func rekeyExchangeTypeName(exchangeType uint8) string {
	switch exchangeType {
	case rekeyExchangeCreateChildSA:
		return "CREATE_CHILD_SA"
	case rekeyExchangeInformational:
		return "INFORMATIONAL"
	default:
		return fmt.Sprintf("exchange-%d", exchangeType)
	}
}

func buildRekeyResponseLossGroups(
	datagrams []rekeyResponseLossDatagram,
	direction rekeyResponseLossDirection,
	key rekeyResponseLossKey,
	response bool,
) ([][]rekeyResponseLossDatagram, error) {
	groups := make([][]rekeyResponseLossDatagram, 0, 4)
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if !datagram.parsedIKE || datagram.parseError != nil || datagram.direction != direction ||
			rekeyResponseLossKeyForIKEPacket(datagram.ikePacket) != key ||
			(datagram.ikePacket.flags&rekeyFlagResponse != 0) != response {
			continue
		}
		fragment := datagram.ikePacket.fragment
		if fragment == nil || fragment.number == 1 {
			groups = append(groups, nil)
		}
		if len(groups) == 0 {
			return nil, E.New("rekey retransmission group does not start with its first packet")
		}
		groups[len(groups)-1] = append(groups[len(groups)-1], datagram)
	}
	for groupIndex := range groups {
		validationError := validateRekeyResponseLossGroup(groups[groupIndex])
		if validationError != nil {
			return nil, E.Cause(validationError, "validate rekey retransmission group ", groupIndex)
		}
	}
	return groups, nil
}

func validateRekeyResponseLossGroup(group []rekeyResponseLossDatagram) error {
	if len(group) == 0 {
		return E.New("empty rekey retransmission group")
	}
	firstFragment := group[0].ikePacket.fragment
	if firstFragment == nil {
		if len(group) != 1 {
			return E.New("unfragmented rekey retransmission group has multiple packets")
		}
		return nil
	}
	if firstFragment.number != 1 || int(firstFragment.total) != len(group) {
		return E.New("incomplete rekey fragment group: first ", firstFragment.number, " total ", firstFragment.total, " received ", len(group))
	}
	for packetIndex := range group {
		fragment := group[packetIndex].ikePacket.fragment
		if fragment == nil || fragment.total != firstFragment.total || fragment.number != uint16(packetIndex+1) {
			return E.New("invalid rekey fragment sequence at packet ", packetIndex)
		}
	}
	return nil
}

func sameRekeyResponseLossGroup(left []rekeyResponseLossDatagram, right []rekeyResponseLossDatagram) bool {
	return slices.EqualFunc(left, right, func(leftDatagram rekeyResponseLossDatagram, rightDatagram rekeyResponseLossDatagram) bool {
		return bytes.Equal(leftDatagram.packet, rightDatagram.packet)
	})
}

func buildRekeyOuterExchanges(packets []rekeyOuterIKEPacket) ([]*rekeyOuterExchange, error) {
	byKey := make(map[rekeyExchangeKey]*rekeyOuterExchange)
	for packetIndex := range packets {
		packet := &packets[packetIndex]
		if packet.exchangeType != rekeyExchangeCreateChildSA && packet.exchangeType != rekeyExchangeInformational &&
			packet.exchangeType != postQuantumFollowupExchangeType {
			continue
		}
		key := rekeyExchangeKeyForPacket(*packet)
		exchange := byKey[key]
		if exchange == nil {
			exchange = &rekeyOuterExchange{key: key, firstIndex: packet.index, lastIndex: packet.index}
			byKey[key] = exchange
		}
		exchange.firstIndex = min(exchange.firstIndex, packet.index)
		exchange.lastIndex = max(exchange.lastIndex, packet.index)
		if packet.flags&rekeyFlagResponse != 0 {
			exchange.responseCount++
			if exchange.response == nil {
				exchange.response = packet
			}
		} else {
			exchange.requestCount++
			if exchange.request == nil {
				exchange.request = packet
			}
		}
	}
	exchanges := make([]*rekeyOuterExchange, 0, len(byKey))
	for _, exchange := range byKey {
		if exchange.request == nil || exchange.response == nil {
			return nil, E.New("incomplete outer rekey exchange type ", exchange.key.exchangeType, " MID ", exchange.key.messageID)
		}
		exchanges = append(exchanges, exchange)
	}
	slices.SortFunc(exchanges, func(left *rekeyOuterExchange, right *rekeyOuterExchange) int {
		return cmp.Compare(left.firstIndex, right.firstIndex)
	})
	return exchanges, nil
}

func rekeyExchangeKeyForPacket(packet rekeyOuterIKEPacket) rekeyExchangeKey {
	key := rekeyExchangeKey{
		pair:         packet.pair,
		exchangeType: packet.exchangeType,
		messageID:    packet.messageID,
	}
	if packet.flags&rekeyFlagResponse == 0 {
		key.requestSource = packet.source
		key.requestDestination = packet.destination
		key.requestOriginalInitiator = packet.flags&rekeyFlagInitiator != 0
	} else {
		key.requestSource = packet.destination
		key.requestDestination = packet.source
		key.requestOriginalInitiator = packet.flags&rekeyFlagInitiator == 0
	}
	return key
}

func rekeyExchangesFor(exchanges []*rekeyOuterExchange, pair rekeyIKEPair, exchangeType uint8) []*rekeyOuterExchange {
	return common.Filter(exchanges, func(exchange *rekeyOuterExchange) bool {
		return exchange.key.pair == pair && exchange.key.exchangeType == exchangeType
	})
}

func assertRekeyExchangeNATT(t *testing.T, exchange *rekeyOuterExchange) {
	t.Helper()
	if exchange.request.sourcePort != 4500 || exchange.request.destPort != 4500 ||
		exchange.response.sourcePort != 4500 || exchange.response.destPort != 4500 {
		t.Fatalf("rekey exchange type %d MID %d did not stay on NAT-T UDP 4500", exchange.key.exchangeType, exchange.key.messageID)
	}
}

func rekeyCaptureInitiatorAddress(t *testing.T, packets []rekeyOuterIKEPacket, pair rekeyIKEPair) netip.Addr {
	t.Helper()
	packetIndex := slices.IndexFunc(packets, func(packet rekeyOuterIKEPacket) bool {
		return packet.pair == pair && packet.flags&rekeyFlagInitiator != 0 && packet.flags&rekeyFlagResponse == 0
	})
	if packetIndex < 0 {
		t.Fatal("rekey capture has no initiator packet for the original IKE SA")
	}
	return packets[packetIndex].source
}

func assertRekeyESPRange(
	t *testing.T,
	packets []rekeyOuterESPPacket,
	pair rekeyChildPair,
	initiatorAddress netip.Addr,
	after int,
	before int,
) {
	t.Helper()
	inboundFound := false
	outboundFound := false
	for packetIndex := range packets {
		packet := packets[packetIndex]
		if packet.index <= after || packet.index >= before {
			continue
		}
		switch packet.spi {
		case pair.inbound:
			if packet.destination != initiatorAddress || packet.source == initiatorAddress {
				t.Fatalf("strongSwan inbound ESP SPI %08x has the wrong outer direction", packet.spi)
			}
			inboundFound = true
		case pair.outbound:
			if packet.source != initiatorAddress || packet.destination == initiatorAddress {
				t.Fatalf("strongSwan outbound ESP SPI %08x has the wrong outer direction", packet.spi)
			}
			outboundFound = true
		}
	}
	if !inboundFound || !outboundFound {
		t.Fatalf("rekey capture range did not carry both ESP directions for SPIs %08x/%08x: inbound=%t outbound=%t", pair.inbound, pair.outbound, inboundFound, outboundFound)
	}
}
