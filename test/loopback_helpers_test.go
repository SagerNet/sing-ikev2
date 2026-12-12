package test

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const loopbackPSK = "sing-ikev2-loopback"

type recordedDatagram struct {
	inbound bool
	peer    netip.AddrPort
	data    []byte
}

type recordingPacketConn struct {
	net.PacketConn
	access    sync.Mutex
	datagrams []recordedDatagram
}

func (c *recordingPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	n, source, err := c.PacketConn.ReadFrom(packet)
	if err == nil {
		c.record(true, source, packet[:n])
	}
	return n, source, err
}

func (c *recordingPacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	c.record(false, destination, packet)
	return c.PacketConn.WriteTo(packet, destination)
}

func (c *recordingPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *recordingPacketConn) record(inbound bool, peer net.Addr, packet []byte) {
	c.access.Lock()
	defer c.access.Unlock()
	c.datagrams = append(c.datagrams, recordedDatagram{
		inbound: inbound,
		peer:    M.SocksaddrFromNet(peer).Unwrap().AddrPort(),
		data:    append([]byte(nil), packet...),
	})
}

func (c *recordingPacketConn) snapshot() []recordedDatagram {
	c.access.Lock()
	defer c.access.Unlock()
	return slices.Clone(c.datagrams)
}

func (c *recordingPacketConn) localAddrPort() netip.AddrPort {
	return M.SocksaddrFromNet(c.LocalAddr()).Unwrap().AddrPort()
}

type recordingLoopbackServer struct {
	loopbackServer
	ike          *recordingPacketConn
	natTraversal *recordingPacketConn
}

func listenRecordingLoopbackServer(t *testing.T, tcpEncapsulation bool) recordingLoopbackServer {
	t.Helper()
	server := listenLoopbackServer(t, tcpEncapsulation)
	ikeConn := &recordingPacketConn{PacketConn: server.transport.PacketConns[0].Conn}
	natTraversalConn := &recordingPacketConn{PacketConn: server.transport.PacketConns[1].Conn}
	server.transport.PacketConns = []ikev2.ServerPacketConn{
		{Conn: ikeConn},
		{Conn: natTraversalConn, NATTraversal: true},
	}
	return recordingLoopbackServer{loopbackServer: server, ike: ikeConn, natTraversal: natTraversalConn}
}

type loopbackServerSetup struct {
	options       ikev2.ServerOptions
	clientAddress netip.Addr
	serverAddress netip.Addr
}

func startLoopbackTestServer(t *testing.T, ctx context.Context, setup loopbackServerSetup, transport ikev2.ServerTransportOptions) *ikev2.Server {
	t.Helper()
	options := setup.options
	options.Context = ctx
	if options.Logger == nil {
		options.Logger = newTestLogger(t, "server")
	}
	if options.NewOutboundQueue == nil {
		options.NewOutboundQueue = newTestOutboundQueue
	}
	if len(options.AddressPools) == 0 {
		options.AddressPools = []netip.Prefix{netip.PrefixFrom(setup.clientAddress, 32)}
	}
	if len(options.Routes) == 0 {
		options.Routes = []netip.Prefix{netip.PrefixFrom(setup.serverAddress, 32)}
	}
	server, err := ikev2.NewServer(options)
	if err != nil {
		t.Fatalf("create loopback server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start loopback server: %v", err)
	}
	return server
}

func newLoopbackTestClient(t *testing.T, ctx context.Context, loopback loopbackServer, options ikev2.ClientOptions) (*ikev2.Client, chan ikev2.TunnelConfigurationEvent) {
	t.Helper()
	options.Context = ctx
	if options.Logger == nil {
		options.Logger = newTestLogger(t, "client")
	}
	if !options.Server.IsValid() {
		options.Server = loopback.address
	}
	if (options.Transport == "" || options.Transport == ikev2.TransportUDP) && options.NATTraversalPort == 0 {
		options.NATTraversalPort = loopback.natTraversalPort
	}
	if options.TCPFallback && options.TCPFallbackPort == 0 {
		options.TCPFallbackPort = loopback.tcpPort
	}
	events := make(chan ikev2.TunnelConfigurationEvent, 16)
	if options.OnTunnelConfiguration == nil {
		options.OnTunnelConfiguration = recordTunnelConfigurationEvents(events)
	}
	client, err := ikev2.NewClient(options)
	if err != nil {
		t.Fatalf("create loopback client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	err = client.Start()
	if err != nil {
		t.Fatalf("start loopback client: %v", err)
	}
	return client, events
}

func waitClientFailure(t *testing.T, client *ikev2.Client, timeout time.Duration) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for {
		status := client.Status()
		if status.Ready {
			t.Fatal("client became ready although the handshake must fail")
		}
		if status.TerminalError != nil {
			return status.TerminalError
		}
		if status.LastError != nil {
			return status.LastError
		}
		select {
		case <-client.StatusUpdated():
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			waitError := client.WaitReady(ctx)
			if waitError == nil {
				t.Fatal("client became ready although the handshake must fail")
			}
			t.Fatalf("client did not report a failure within %s: %v", timeout, waitError)
			return nil
		}
	}
}

func assertClientNeverReady(t *testing.T, client *ikev2.Client, duration time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	err := client.WaitReady(ctx)
	if err == nil {
		t.Fatal("client became ready although the handshake must fail")
	}
}

func loadTLSCertificate(t *testing.T, certificatePEM []byte, keyPEM []byte) *tls.Certificate {
	t.Helper()
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatalf("load TLS certificate: %v", err)
	}
	return &certificate
}

func certificateChainPEM(certificates ...[]byte) []byte {
	var chain []byte
	for _, certificate := range certificates {
		chain = append(chain, certificate...)
	}
	return chain
}

const (
	natDetectionSourceIP      = 16388
	natDetectionDestinationIP = 16389
)

type natDetectionHashes struct {
	source      []byte
	destination []byte
}

func natDetectionHash(initiatorSPI uint64, responderSPI uint64, address netip.AddrPort) []byte {
	hash := sha1.New()
	var spis [16]byte
	binary.BigEndian.PutUint64(spis[0:8], initiatorSPI)
	binary.BigEndian.PutUint64(spis[8:16], responderSPI)
	hash.Write(spis[:])
	hash.Write(address.Addr().Unmap().AsSlice())
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], address.Port())
	hash.Write(port[:])
	return hash.Sum(nil)
}

func notifyPayloadData(payloads []fragmentationCapturePayload, notifyType uint16) ([]byte, bool) {
	for _, payload := range payloads {
		if payload.kind != fragmentationPayloadNotify || len(payload.body) < 4 {
			continue
		}
		spiSize := int(payload.body[1])
		if binary.BigEndian.Uint16(payload.body[2:4]) != notifyType || len(payload.body) < 4+spiSize {
			continue
		}
		return payload.body[4+spiSize:], true
	}
	return nil, false
}

func extractNATDetectionHashes(packet fragmentationCaptureIKEPacket) (natDetectionHashes, error) {
	source, found := notifyPayloadData(packet.payloads, natDetectionSourceIP)
	if !found {
		return natDetectionHashes{}, E.New("IKE_SA_INIT message has no NAT_DETECTION_SOURCE_IP")
	}
	destination, found := notifyPayloadData(packet.payloads, natDetectionDestinationIP)
	if !found {
		return natDetectionHashes{}, E.New("IKE_SA_INIT message has no NAT_DETECTION_DESTINATION_IP")
	}
	return natDetectionHashes{source: source, destination: destination}, nil
}

type recordedIKEMessage struct {
	datagram recordedDatagram
	packet   fragmentationCaptureIKEPacket
}

type recordedTraffic struct {
	ike             []recordedIKEMessage
	inboundESP      int
	outboundESP     int
	keepalives      int
	unparsedIKEData int
}

func classifyRecordedDatagrams(t *testing.T, datagrams []recordedDatagram, natTraversal bool) recordedTraffic {
	t.Helper()
	var traffic recordedTraffic
	for _, datagram := range datagrams {
		if natTraversal {
			if len(datagram.data) == 1 && datagram.data[0] == 0xff {
				traffic.keepalives++
				continue
			}
			if len(datagram.data) >= 8 && binary.BigEndian.Uint32(datagram.data[0:4]) != 0 {
				if datagram.inbound {
					traffic.inboundESP++
				} else {
					traffic.outboundESP++
				}
				continue
			}
		}
		packet, parsed, err := parseFragmentationDatagram(datagram.data, natTraversal)
		if !parsed || err != nil {
			traffic.unparsedIKEData++
			continue
		}
		traffic.ike = append(traffic.ike, recordedIKEMessage{datagram: datagram, packet: packet})
	}
	return traffic
}

func findIKESAInitExchange(t *testing.T, messages []recordedIKEMessage) (request recordedIKEMessage, response recordedIKEMessage) {
	t.Helper()
	for _, candidate := range messages {
		if candidate.packet.exchangeType != fragmentationExchangeIKESAInit || !candidate.datagram.inbound || candidate.packet.response() {
			continue
		}
		if _, found := notifyPayloadData(candidate.packet.payloads, natDetectionSourceIP); !found {
			continue
		}
		for _, answer := range messages {
			if answer.datagram.inbound || answer.packet.exchangeType != fragmentationExchangeIKESAInit || !answer.packet.response() {
				continue
			}
			if answer.packet.initiatorSPI != candidate.packet.initiatorSPI || answer.packet.responderSPI == 0 {
				continue
			}
			if !hasPayload(answer.packet.payloads, fragmentationPayloadSecurityAssociation) {
				continue
			}
			request = candidate
			response = answer
		}
	}
	if request.packet.initiatorSPI == 0 {
		t.Fatal("no accepted IKE_SA_INIT exchange was recorded")
	}
	return request, response
}

func hasPayload(payloads []fragmentationCapturePayload, kind uint8) bool {
	return slices.ContainsFunc(payloads, func(payload fragmentationCapturePayload) bool {
		return payload.kind == kind
	})
}

type saTransform struct {
	kind      uint8
	id        uint16
	keyLength uint16
}

func selectedIKETransforms(packet fragmentationCaptureIKEPacket) ([]saTransform, error) {
	var body []byte
	for _, payload := range packet.payloads {
		if payload.kind == fragmentationPayloadSecurityAssociation {
			body = payload.body
		}
	}
	if body == nil {
		return nil, E.New("IKE_SA_INIT response has no SA payload")
	}
	if len(body) < 8 {
		return nil, E.New("truncated SA proposal")
	}
	if body[0] != 0 {
		return nil, E.New("IKE_SA_INIT response selected more than one proposal")
	}
	proposalLength := int(binary.BigEndian.Uint16(body[2:4]))
	if proposalLength != len(body) {
		return nil, E.New("invalid SA proposal length")
	}
	spiSize := int(body[6])
	transformCount := int(body[7])
	offset := 8 + spiSize
	transforms := make([]saTransform, 0, transformCount)
	for range transformCount {
		if len(body)-offset < 8 {
			return nil, E.New("truncated SA transform")
		}
		transformLength := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		if transformLength < 8 || transformLength > len(body)-offset {
			return nil, E.New("invalid SA transform length")
		}
		transform := saTransform{
			kind: body[offset+4],
			id:   binary.BigEndian.Uint16(body[offset+6 : offset+8]),
		}
		attributes := body[offset+8 : offset+transformLength]
		for len(attributes) >= 4 {
			attributeType := binary.BigEndian.Uint16(attributes[0:2])
			if attributeType&0x8000 == 0 {
				attributeLength := int(binary.BigEndian.Uint16(attributes[2:4]))
				if 4+attributeLength > len(attributes) {
					return nil, E.New("invalid SA transform attribute length")
				}
				attributes = attributes[4+attributeLength:]
				continue
			}
			if attributeType&0x7fff == 14 {
				transform.keyLength = binary.BigEndian.Uint16(attributes[2:4])
			}
			attributes = attributes[4:]
		}
		transforms = append(transforms, transform)
		offset += transformLength
	}
	return transforms, nil
}
