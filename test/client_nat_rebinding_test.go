package test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type natRebindingDialer struct {
	access sync.Mutex
	conns  []*natRebindingConn
}

type natRebindingConn struct {
	access  sync.Mutex
	current *net.UDPConn
	stale   []*net.UDPConn
	remote  *net.UDPAddr
}

type natInspectionRelay struct {
	clientSide     net.PacketConn
	activeUpstream atomic.Pointer[net.UDPConn]
	serverTarget   *net.UDPAddr
	clientAddr     atomic.Pointer[net.UDPAddr]
	holdFirstESP   atomic.Bool
	heldESP        chan []byte
}

func (d *natRebindingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network != N.NetworkUDP {
		return N.SystemDialer.DialContext(ctx, network, destination)
	}
	conn, err := net.DialUDP("udp4", nil, destination.UDPAddr())
	if err != nil {
		return nil, err
	}
	rebindingConn := &natRebindingConn{current: conn, remote: destination.UDPAddr()}
	d.access.Lock()
	d.conns = append(d.conns, rebindingConn)
	d.access.Unlock()
	return rebindingConn, nil
}

func (d *natRebindingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func (d *natRebindingDialer) rebind(t *testing.T, remotePort uint16) {
	t.Helper()
	d.access.Lock()
	target := common.Find(d.conns, func(conn *natRebindingConn) bool {
		return conn.remote.Port == int(remotePort)
	})
	d.access.Unlock()
	if target == nil {
		t.Fatal("client did not dial the NAT traversal port")
	}
	err := target.rebind()
	if err != nil {
		t.Fatalf("rebind client UDP socket: %v", err)
	}
}

func (c *natRebindingConn) socket() *net.UDPConn {
	c.access.Lock()
	defer c.access.Unlock()
	return c.current
}

func (c *natRebindingConn) rebind() error {
	replacement, err := net.DialUDP("udp4", nil, c.remote)
	if err != nil {
		return err
	}
	c.access.Lock()
	previous := c.current
	c.current = replacement
	c.stale = append(c.stale, previous)
	c.access.Unlock()
	return previous.SetReadDeadline(time.Now())
}

func (c *natRebindingConn) Read(buffer []byte) (int, error) {
	for {
		socket := c.socket()
		n, err := socket.Read(buffer)
		if err != nil && c.socket() != socket {
			continue
		}
		return n, err
	}
}

func (c *natRebindingConn) Write(buffer []byte) (int, error) {
	return c.socket().Write(buffer)
}

func (c *natRebindingConn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	for _, socket := range c.stale {
		_ = socket.Close()
	}
	return c.current.Close()
}

func (c *natRebindingConn) LocalAddr() net.Addr {
	return c.socket().LocalAddr()
}

func (c *natRebindingConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *natRebindingConn) SetDeadline(deadline time.Time) error {
	return c.socket().SetDeadline(deadline)
}

func (c *natRebindingConn) SetReadDeadline(deadline time.Time) error {
	return c.socket().SetReadDeadline(deadline)
}

func (c *natRebindingConn) SetWriteDeadline(deadline time.Time) error {
	return c.socket().SetWriteDeadline(deadline)
}

func (c *natRebindingConn) Upstream() any {
	return c.socket()
}

func TestClientRecoversFromNATRebinding(t *testing.T) {
	t.Parallel()
	clientAddress := netip.MustParseAddr("10.156.0.2")
	serverAddress := netip.MustParseAddr("10.156.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	loopback := listenLoopbackServer(t, false)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          ctx,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(strongSwanInteropPSK)},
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
	dialer := &natRebindingDialer{}
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:           newTestLogger(t, "client"),
		Context:          ctx,
		Server:           loopback.address,
		NATTraversalPort: loopback.natTraversalPort,
		LocalID:          "client.test",
		RemoteID:         "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(strongSwanInteropPSK),
		},
		Dialer:                dialer,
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
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 16))

	dialer.rebind(t, loopback.natTraversalPort)
	err = writeClientDataPacket(client, buildICMPEchoRequest(t, clientAddress, serverAddress, 0x7d00, 2, make([]byte, 16)))
	if err != nil {
		t.Fatalf("write intermediate rebound packet: %v", err)
	}
	dialer.rebind(t, loopback.natTraversalPort)

	deadline := time.Now().Add(3 * time.Second)
	for sequence := uint16(3); ; sequence++ {
		if time.Now().After(deadline) {
			t.Fatal("server-to-client traffic did not recover after NAT rebinding")
		}
		request := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x7d00, sequence, make([]byte, 16))
		err = writeClientDataPacket(client, request)
		if err != nil {
			t.Fatalf("write inner echo request %d: %v", sequence, err)
		}
		var matchedRequest []byte
		for matchedRequest == nil {
			readContext, cancelRead := context.WithTimeout(ctx, 2*time.Second)
			dataPacket, readError := readServerDataPacket(readContext, server)
			cancelRead()
			if readError != nil {
				t.Fatalf("read server inner echo request %d after NAT rebinding: %v", sequence, readError)
			}
			parsed, _, _, parseErr := parseICMPEchoPacket(dataPacket)
			if parseErr == nil && parsed.sequence == sequence {
				matchedRequest = dataPacket
			}
		}
		err = writeServerDataPacket(server, buildICMPEchoReply(t, matchedRequest))
		if err != nil {
			t.Fatalf("write server inner echo reply %d: %v", sequence, err)
		}
		readContext, cancelRead := context.WithTimeout(ctx, 150*time.Millisecond)
		clientReply, readError := readClientDataPacket(readContext, client)
		cancelRead()
		if readError == nil && validateICMPEchoReply(request, clientReply) == nil {
			return
		}
	}
}

func startNATInspectionRelay(t *testing.T, serverNATT *net.UDPAddr) *natInspectionRelay {
	t.Helper()
	clientSide, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen relay client side: %v", err)
	}
	t.Cleanup(func() { _ = clientSide.Close() })
	upstream, err := net.DialUDP("udp4", nil, serverNATT)
	if err != nil {
		t.Fatalf("dial relay upstream: %v", err)
	}
	t.Cleanup(func() { _ = upstream.Close() })
	relay := &natInspectionRelay{
		clientSide:   clientSide,
		serverTarget: serverNATT,
		heldESP:      make(chan []byte, 1),
	}
	relay.activeUpstream.Store(upstream)
	go relay.pumpClientToServer()
	go relay.pumpServerToClient(upstream, nil)
	return relay
}

func (r *natInspectionRelay) pumpClientToServer() {
	buffer := make([]byte, 65535)
	for {
		n, addr, err := r.clientSide.ReadFrom(buffer)
		if err != nil {
			return
		}
		udpAddr := addr.(*net.UDPAddr)
		r.clientAddr.Store(udpAddr)
		packet := append([]byte(nil), buffer[:n]...)
		isESP := n >= 8 && binary.BigEndian.Uint32(packet[:4]) != 0 && !(n == 1 && packet[0] == 0xff)
		if isESP && r.holdFirstESP.Swap(false) {
			select {
			case r.heldESP <- packet:
			default:
			}
			continue
		}
		upstream := r.activeUpstream.Load()
		if upstream != nil {
			_, _ = upstream.Write(packet)
		}
	}
}

func (r *natInspectionRelay) pumpServerToClient(upstream *net.UDPConn, dropFirstIKE chan<- struct{}) {
	buffer := make([]byte, 65535)
	for {
		n, err := upstream.Read(buffer)
		if err != nil {
			return
		}
		if r.activeUpstream.Load() != upstream {
			continue
		}
		if dropFirstIKE != nil && n >= 4 && binary.BigEndian.Uint32(buffer[:4]) == 0 {
			close(dropFirstIKE)
			dropFirstIKE = nil
			continue
		}
		clientAddr := r.clientAddr.Load()
		if clientAddr != nil {
			_, _ = r.clientSide.WriteTo(buffer[:n], clientAddr)
		}
	}
}

func (r *natInspectionRelay) rebindAndDropFirstIKE(t *testing.T) <-chan struct{} {
	t.Helper()
	replacement, err := net.DialUDP("udp4", nil, r.serverTarget)
	if err != nil {
		t.Fatalf("dial rebound upstream: %v", err)
	}
	t.Cleanup(func() { _ = replacement.Close() })
	old := r.activeUpstream.Swap(replacement)
	_ = old.Close()
	dropped := make(chan struct{})
	go r.pumpServerToClient(replacement, dropped)
	return dropped
}

func TestServerNATRebindingReturnRoutabilityCheck(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.187.0.2")
	serverAddress := netip.MustParseAddr("10.187.0.1")
	loopback := listenLoopbackServer(t, false)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:        ctx,
		Logger:         newTestLogger(t, "server"),
		LocalID:        "server.test",
		Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(strongSwanInteropPSK)},
		AddressPools:   []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:         []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Timing: ikev2.TimingOptions{
			RetransmissionDelays: []time.Duration{80 * time.Millisecond, 160 * time.Millisecond, 320 * time.Millisecond},
		},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	err = server.Start(loopback.transport)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}

	serverNATT := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(loopback.natTraversalPort)}
	relay := startNATInspectionRelay(t, serverNATT)
	relayPort := M.SocksaddrFromNet(relay.clientSide.LocalAddr()).Port

	configurations := make(chan ikev2.TunnelConfiguration, 2)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:               ctx,
		Logger:                newTestLogger(t, "client"),
		Server:                loopback.address,
		NATTraversalPort:      relayPort,
		LocalID:               "client.test",
		RemoteID:              "server.test",
		Authentication:        ikev2.ClientAuthenticationOptions{PresharedKey: []byte(strongSwanInteropPSK)},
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

	relay.holdFirstESP.Store(true)
	heldReq := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8400, 1, make([]byte, 32))
	err = writeClientDataPacket(client, heldReq)
	if err != nil {
		t.Fatalf("write held ESP packet: %v", err)
	}
	var delayedESPPacket []byte
	select {
	case delayedESPPacket = <-relay.heldESP:
	case <-ctx.Done():
		t.Fatal("timed out capturing held ESP packet")
	}

	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 2, make([]byte, 32))

	attackerSocket, err := net.DialUDP("udp4", nil, serverNATT)
	if err != nil {
		t.Fatalf("dial attacker socket: %v", err)
	}
	t.Cleanup(func() { _ = attackerSocket.Close() })
	_, err = attackerSocket.Write(delayedESPPacket)
	if err != nil {
		t.Fatalf("inject delayed lower-sequence ESP packet: %v", err)
	}
	delayedInner, err := readServerDataPacket(ctx, server)
	if err != nil {
		t.Fatalf("read valid delayed inner packet: %v", err)
	}
	parsedDelayed, _, _, err := parseICMPEchoPacket(delayedInner)
	if err != nil || parsedDelayed.sequence != 1 {
		t.Fatalf("unexpected delayed inner packet: seq=%d err=%v", parsedDelayed.sequence, err)
	}
	_ = attackerSocket.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	attackerBuf := make([]byte, 2048)
	if n, readErr := attackerSocket.Read(attackerBuf); readErr == nil && n > 0 {
		t.Fatalf("server sent %d-byte packet to lower-sequence ESP source", n)
	}

	relay.holdFirstESP.Store(true)
	spoofedTriggerReq := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8400, 3, make([]byte, 32))
	err = writeClientDataPacket(client, spoofedTriggerReq)
	if err != nil {
		t.Fatalf("write spoofed trigger ESP packet: %v", err)
	}
	var highestESPPacket []byte
	select {
	case highestESPPacket = <-relay.heldESP:
	case <-ctx.Done():
		t.Fatal("timed out capturing highest-sequence ESP packet")
	}
	victimSocket, err := net.DialUDP("udp4", nil, serverNATT)
	if err != nil {
		t.Fatalf("dial victim socket: %v", err)
	}
	t.Cleanup(func() { _ = victimSocket.Close() })
	_, err = victimSocket.Write(highestESPPacket)
	if err != nil {
		t.Fatalf("inject forged-source highest-sequence ESP packet: %v", err)
	}
	spoofedInner, err := readServerDataPacket(ctx, server)
	if err != nil {
		t.Fatalf("read highest-sequence inner packet: %v", err)
	}
	err = writeServerDataPacket(server, buildICMPEchoReply(t, spoofedInner))
	if err != nil {
		t.Fatalf("write server reply while RRC unverified: %v", err)
	}
	clientReply, err := readClientDataPacket(ctx, client)
	if err != nil {
		t.Fatalf("legitimate client did not receive reply during unverified forged RRC: %v", err)
	}
	if validateICMPEchoReply(spoofedTriggerReq, clientReply) != nil {
		t.Fatal("mismatched echo reply on legitimate client")
	}
	_ = victimSocket.SetReadDeadline(time.Now().Add(240 * time.Millisecond))
	var victimPackets, victimBytes int
	for {
		n, readErr := victimSocket.Read(attackerBuf)
		if readErr != nil {
			break
		}
		if n >= 4 && binary.BigEndian.Uint32(attackerBuf[:4]) != 0 {
			t.Fatal("server reflected ESP packet to unverified forged victim socket")
		}
		victimPackets++
		victimBytes += n
	}
	if victimPackets != 1 || victimBytes > 2*len(highestESPPacket) {
		t.Fatalf("unexpected RRC probe to unverified victim: packets=%d bytes=%d trigger=%d", victimPackets, victimBytes, len(highestESPPacket))
	}
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 4, make([]byte, 32))

	dropped := relay.rebindAndDropFirstIKE(t)
	recoveryCtx, cancelRecovery := context.WithTimeout(ctx, 2*time.Second)
	defer cancelRecovery()
	for seq := uint16(10); recoveryCtx.Err() == nil; seq++ {
		req := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8400, seq, make([]byte, 32))
		err = writeClientDataPacket(client, req)
		if err != nil {
			t.Fatalf("write post-rebind request: %v", err)
		}
		in, readErr := readServerDataPacket(recoveryCtx, server)
		if readErr != nil {
			t.Fatalf("read post-rebind request: %v", readErr)
		}
		err = writeServerDataPacket(server, buildICMPEchoReply(t, in))
		if err != nil {
			t.Fatalf("write post-rebind reply: %v", err)
		}
		if dropped != nil {
			select {
			case <-dropped:
				dropped = nil
				continue
			case <-recoveryCtx.Done():
				t.Fatal("relay did not receive the first IKE probe after rebinding")
			}
		}
		waitCtx, cancelWait := context.WithTimeout(recoveryCtx, 150*time.Millisecond)
		out, readErr := readClientDataPacket(waitCtx, client)
		cancelWait()
		if readErr == nil && validateICMPEchoReply(req, out) == nil {
			return
		}
	}
	t.Fatal("tunnel did not recover via COOKIE2 RRC after relay NAT port rebinding")
}
