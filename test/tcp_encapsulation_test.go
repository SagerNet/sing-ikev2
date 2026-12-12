package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	tcpEncapsulationPSK        = "sing-ikev2-tcp-encapsulation"
	tcpEncapsulationRelaySize  = 11
	tcpEncapsulationRelaySplit = 4096
	tcpEncapsulationRelayDelay = 200 * time.Microsecond
)

var tcpEncapsulationStreamPrefix = []byte("IKETCP")

type rfc9329StreamValidator struct {
	direction    string
	expectPrefix bool
	started      bool
	prefixSeen   bool
	pending      []byte
	ikeFrames    int
	espFrames    int
	failures     []string
}

func (v *rfc9329StreamValidator) fail(message string) {
	v.failures = append(v.failures, v.direction+": "+message)
}

func (v *rfc9329StreamValidator) consume(data []byte) {
	v.pending = append(v.pending, data...)
	if !v.started {
		if len(v.pending) < len(tcpEncapsulationStreamPrefix) {
			return
		}
		v.started = true
		carriesPrefix := bytes.Equal(v.pending[:len(tcpEncapsulationStreamPrefix)], tcpEncapsulationStreamPrefix)
		if v.expectPrefix != carriesPrefix {
			if v.expectPrefix {
				v.fail("stream does not begin with the IKETCP prefix")
			} else {
				v.fail("stream begins with the IKETCP prefix")
			}
			return
		}
		if carriesPrefix {
			v.prefixSeen = true
			v.pending = v.pending[len(tcpEncapsulationStreamPrefix):]
		}
	}
	if v.expectPrefix && !v.prefixSeen {
		return
	}
	for {
		if len(v.pending) < 2 {
			return
		}
		frameLength := int(binary.BigEndian.Uint16(v.pending))
		if frameLength <= 2 {
			v.fail("frame length " + strconv.Itoa(frameLength) + " does not exceed the length field itself")
			return
		}
		if len(v.pending) < frameLength {
			return
		}
		payload := v.pending[2:frameLength]
		if len(payload) >= 4 && binary.BigEndian.Uint32(payload) == 0 {
			message := payload[4:]
			if len(message) < 28 {
				v.fail("IKE frame carries a truncated IKE header")
				return
			}
			declaredLength := binary.BigEndian.Uint32(message[24:28])
			if int(declaredLength) != len(message) {
				v.fail("IKE frame length " + strconv.Itoa(len(message)) +
					" does not match the declared IKE message length " + strconv.Itoa(int(declaredLength)))
				return
			}
			v.ikeFrames++
		} else {
			if len(payload) < 8 {
				v.fail("ESP frame is shorter than an ESP header")
				return
			}
			v.espFrames++
		}
		v.pending = v.pending[frameLength:]
	}
}

type rfc9329Relay struct {
	port            uint16
	access          sync.Mutex
	connectionCount int
	initiator       rfc9329StreamValidator
	responder       rfc9329StreamValidator
}

func startRFC9329Relay(t *testing.T, serverAddress string) *rfc9329Relay {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen RFC 9329 relay: %v", err)
	}
	t.Cleanup(func() {
		closeError := listener.Close()
		if closeError != nil {
			t.Errorf("close RFC 9329 relay: %v", closeError)
		}
	})
	relay := &rfc9329Relay{
		port:      M.SocksaddrFromNet(listener.Addr()).Port,
		initiator: rfc9329StreamValidator{direction: "initiator", expectPrefix: true},
		responder: rfc9329StreamValidator{direction: "responder"},
	}
	go relay.run(listener, serverAddress)
	return relay
}

func (r *rfc9329Relay) run(listener net.Listener, serverAddress string) {
	for {
		clientConn, acceptError := listener.Accept()
		if acceptError != nil {
			return
		}
		serverConn, dialError := net.Dial("tcp4", serverAddress)
		if dialError != nil {
			_ = clientConn.Close()
			continue
		}
		r.access.Lock()
		r.connectionCount++
		validated := r.connectionCount == 1
		r.access.Unlock()
		if validated {
			go r.pipe(serverConn, clientConn, &r.initiator)
			go r.pipe(clientConn, serverConn, &r.responder)
			continue
		}
		go func() {
			_, _ = bufio.Copy(serverConn, clientConn)
			_ = serverConn.Close()
			_ = clientConn.Close()
		}()
		go func() {
			_, _ = bufio.Copy(clientConn, serverConn)
			_ = clientConn.Close()
			_ = serverConn.Close()
		}()
	}
}

func (r *rfc9329Relay) pipe(destination net.Conn, source net.Conn, validator *rfc9329StreamValidator) {
	defer func() {
		_ = destination.Close()
		_ = source.Close()
	}()
	buffer := make([]byte, 4096)
	relayed := 0
	for {
		n, readError := source.Read(buffer)
		if n > 0 {
			r.access.Lock()
			validator.consume(buffer[:n])
			r.access.Unlock()
			writeError := writeRelayChunks(destination, buffer[:n], &relayed)
			if writeError != nil {
				return
			}
		}
		if readError != nil {
			return
		}
	}
}

func writeRelayChunks(destination net.Conn, data []byte, relayed *int) error {
	for len(data) != 0 {
		size := len(data)
		splitting := *relayed < tcpEncapsulationRelaySplit
		if splitting {
			size = min(size, tcpEncapsulationRelaySize)
		}
		n, writeError := destination.Write(data[:size])
		if writeError != nil {
			return writeError
		}
		*relayed += n
		data = data[n:]
		if splitting {
			time.Sleep(tcpEncapsulationRelayDelay)
		}
	}
	return nil
}

func (r *rfc9329Relay) assertConformance(t *testing.T) {
	t.Helper()
	r.access.Lock()
	defer r.access.Unlock()
	failures := append(append([]string(nil), r.initiator.failures...), r.responder.failures...)
	if len(failures) != 0 {
		t.Fatalf("RFC 9329 stream conformance failures: %v", failures)
	}
	if r.connectionCount != 1 {
		t.Fatalf("unexpected RFC 9329 relay connection count: %d", r.connectionCount)
	}
	if r.initiator.ikeFrames == 0 || r.responder.ikeFrames == 0 {
		t.Fatalf("IKE was not carried over the TCP stream: initiator %d, responder %d",
			r.initiator.ikeFrames, r.responder.ikeFrames)
	}
	if r.initiator.espFrames == 0 || r.responder.espFrames == 0 {
		t.Fatalf("ESP was not carried over the TCP stream: initiator %d, responder %d",
			r.initiator.espFrames, r.responder.espFrames)
	}
}

func TestTCPEncapsulationTunnel(t *testing.T) {
	t.Parallel()
	clientAddress := netip.MustParseAddr("10.118.0.2")
	serverAddress := netip.MustParseAddr("10.118.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	loopback := listenLoopbackServer(t, true)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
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
	err = server.Start(loopback.transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	relay := startRFC9329Relay(t, M.SocksaddrFrom(loopback.address.Addr, loopback.tcpPort).String())
	clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:    newTestLogger(t, "client"),
		Context:   clientContext,
		Server:    M.SocksaddrFrom(loopback.address.Addr, relay.port),
		Transport: ikev2.TransportTCP,
		LocalID:   "client.test",
		RemoteID:  "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(tcpEncapsulationPSK),
		},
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
	configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	if configuration.MTU == 0 {
		t.Fatal("IKEv2 client negotiated a zero tunnel MTU")
	}
	exchangeTunnelEcho(t, client, server, serverContext, clientContext, clientAddress, serverAddress,
		1, make([]byte, 16))
	exchangeTunnelEcho(t, client, server, serverContext, clientContext, clientAddress, serverAddress,
		2, make([]byte, int(configuration.MTU)-28))
	relay.assertConformance(t)
}

type tcpDomainPeerDialer struct {
	N.Dialer
	address netip.Addr
}

func (d tcpDomainPeerDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, M.SocksaddrFrom(d.address, destination.Port))
	if err != nil {
		return nil, err
	}
	return &tcpDomainPeerConn{Conn: conn, destination: destination}, nil
}

type tcpDomainPeerConn struct {
	net.Conn
	destination M.Socksaddr
}

func (c *tcpDomainPeerConn) RemoteAddr() net.Addr {
	return c.destination
}

func (c *tcpDomainPeerConn) Upstream() any {
	return c.Conn
}

func TestTCPEncapsulationWithoutPeerAddress(t *testing.T) {
	t.Parallel()
	clientAddress := netip.MustParseAddr("10.155.0.2")
	serverAddress := netip.MustParseAddr("10.155.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	loopback := listenLoopbackServer(t, true)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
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
	err = server.Start(loopback.transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:    newTestLogger(t, "client"),
		Context:   clientContext,
		Server:    M.ParseSocksaddrHostPort("server.test", loopback.tcpPort),
		Transport: ikev2.TransportTCP,
		Dialer: tcpDomainPeerDialer{
			Dialer:  N.SystemDialer,
			address: netip.MustParseAddr("127.0.0.1"),
		},
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(tcpEncapsulationPSK),
		},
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
	waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	exchangeTunnelEcho(t, client, server, serverContext, clientContext, clientAddress, serverAddress, 1, make([]byte, 16))
}

func exchangeTunnelEcho(
	t *testing.T,
	client *ikev2.Client,
	server *ikev2.Server,
	serverContext context.Context,
	clientContext context.Context,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	sequence uint16,
	payload []byte,
) {
	t.Helper()
	for payloadIndex := range payload {
		payload[payloadIndex] = byte(payloadIndex)
	}
	request := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x7c00, sequence, payload)
	err := writeClientDataPacket(client, request)
	if err != nil {
		t.Fatalf("write inner echo request %d: %v", sequence, err)
	}
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read server inner echo request %d: %v", sequence, err)
	}
	parsed, _, _, err := parseICMPEchoPacket(dataPacket)
	if err != nil {
		t.Fatalf("parse server inner echo request %d: %v", sequence, err)
	}
	if parsed.reply || parsed.sourceAddress != clientAddress || parsed.destinationAddress != serverAddress {
		t.Fatalf("unexpected server inner echo request %d: %+v", sequence, parsed)
	}
	reply := buildICMPEchoReply(t, dataPacket)
	err = writeServerDataPacket(server, reply)
	if err != nil {
		t.Fatalf("write server inner echo reply %d: %v", sequence, err)
	}
	readContext, cancelRead = context.WithTimeout(clientContext, 15*time.Second)
	clientReply, err := readClientDataPacket(readContext, client)
	cancelRead()
	if err != nil {
		t.Fatalf("read client inner echo reply %d: %v", sequence, err)
	}
	validateError := validateICMPEchoReply(request, clientReply)
	if validateError != nil {
		t.Fatalf("validate client inner echo reply %d: %v", sequence, validateError)
	}
}

var (
	_ N.Dialer = tcpDomainPeerDialer{}
	_ net.Conn = (*tcpDomainPeerConn)(nil)
)

type pipeListener struct {
	incoming chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case conn := <-l.incoming:
		return conn, nil
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return common.Must1(net.ResolveUnixAddr("unix", "ikev2-pipe"))
}

type pipeDialer struct {
	listener *pipeListener
}

func (d pipeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	select {
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	case <-d.listener.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	case d.listener.incoming <- serverConn:
		return clientConn, nil
	}
}

func (d pipeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("unexpected UDP listen on pipeDialer")
}

func TestServerPipeTCPListener(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.175.0.2")
	serverAddress := netip.MustParseAddr("10.175.0.1")
	listener := &pipeListener{incoming: make(chan net.Conn, 4), closed: make(chan struct{})}
	t.Cleanup(func() { _ = listener.Close() })
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "server"),
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	err = server.Start(ikev2.ServerTransportOptions{TCPListener: listener})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:               ctx,
		Logger:                newTestLogger(t, "client"),
		Server:                M.ParseSocksaddrHostPort("server.test", 4500),
		Transport:             ikev2.TransportTCP,
		RemoteID:              "server.test",
		Authentication:        ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		Dialer:                pipeDialer{listener: listener},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	err = client.Start()
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
}
