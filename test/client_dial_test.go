package test

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	testOuterClientFrontHeadroom = 263
	testOuterClientRearHeadroom  = 32
)

type contextBoundProxyDialer struct {
	serverHost string
	ikeTarget  M.Socksaddr
	nattTarget M.Socksaddr
	tcpTarget  M.Socksaddr
	bareSocket bool
	proxyPeer  *net.TCPAddr
	access     sync.Mutex
	dialed     []M.Socksaddr
}

type proxyHeadroomConn struct {
	net.Conn
	remoteAddr net.Addr
	stopAbort  func() bool
}

type portMappingDialer struct {
	access     sync.Mutex
	dialed     []M.Socksaddr
	portMap    map[netip.Addr]map[uint16]M.Socksaddr
	blockedNet atomic.Int32
}

func (d *contextBoundProxyDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.dialed = append(d.dialed, destination)
	d.access.Unlock()
	if destination.Fqdn != d.serverHost {
		return nil, E.New("unexpected proxied dial destination: ", destination)
	}
	var (
		conn       net.Conn
		err        error
		remoteAddr net.Addr
	)
	switch network {
	case N.NetworkUDP:
		target := d.ikeTarget
		if destination.Port == d.nattTarget.Port {
			target = d.nattTarget
		}
		conn, err = N.SystemDialer.DialContext(ctx, N.NetworkUDP, target)
		remoteAddr = &net.UDPAddr{IP: d.proxyPeer.IP, Port: d.proxyPeer.Port}
	case N.NetworkTCP:
		conn, err = N.SystemDialer.DialContext(ctx, N.NetworkTCP, d.tcpTarget)
		remoteAddr = d.proxyPeer
	default:
		return nil, E.New("unsupported network: ", network)
	}
	if err != nil {
		return nil, err
	}
	if d.bareSocket {
		context.AfterFunc(ctx, func() {
			_ = conn.Close()
		})
		return conn, nil
	}
	wrapped := &proxyHeadroomConn{Conn: conn, remoteAddr: remoteAddr}
	wrapped.stopAbort = context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	return wrapped, nil
}

func (d *contextBoundProxyDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func (d *contextBoundProxyDialer) destinations() []M.Socksaddr {
	d.access.Lock()
	defer d.access.Unlock()
	return slices.Clone(d.dialed)
}

func (c *proxyHeadroomConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *proxyHeadroomConn) FrontHeadroom() int {
	return testOuterClientFrontHeadroom
}

func (c *proxyHeadroomConn) RearHeadroom() int {
	return testOuterClientRearHeadroom
}

func (c *proxyHeadroomConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	payload := append([]byte(nil), buffer.Bytes()...)
	_ = buffer.ExtendHeader(testOuterClientFrontHeadroom)
	_ = buffer.Extend(testOuterClientRearHeadroom)
	_, err := c.Conn.Write(payload)
	return err
}

func (c *proxyHeadroomConn) Close() error {
	if c.stopAbort != nil {
		c.stopAbort()
	}
	return c.Conn.Close()
}

func TestClientProxiedDomainDialing(t *testing.T) {
	t.Parallel()
	for _, tcpEncapsulation := range []bool{false, true} {
		for _, bareSocket := range []bool{false, true} {
			name := "UDP"
			if tcpEncapsulation {
				name = "TCP"
			}
			if bareSocket {
				name += "-BareSocket"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				t.Cleanup(cancel)
				clientAddress := netip.MustParseAddr("10.171.0.2")
				serverAddress := netip.MustParseAddr("10.171.0.1")
				loopback := listenLoopbackServer(t, tcpEncapsulation)
				server, err := ikev2.NewServer(ikev2.ServerOptions{
					Context:          ctx,
					Logger:           newTestLogger(t, "server"),
					LocalID:          "server.test",
					PresharedKey:     []byte(tcpEncapsulationPSK),
					AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
					Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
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
				dialer := &contextBoundProxyDialer{
					serverHost: "server.test",
					ikeTarget:  loopback.address,
					nattTarget: M.SocksaddrFrom(loopback.address.Addr, loopback.natTraversalPort),
					tcpTarget:  M.SocksaddrFrom(loopback.address.Addr, loopback.tcpPort),
					bareSocket: bareSocket,
					proxyPeer:  &net.TCPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 1080},
				}
				configurations := make(chan ikev2.TunnelConfiguration, 4)
				client, err := ikev2.NewClient(ikev2.ClientOptions{
					Context:               ctx,
					Logger:                newTestLogger(t, "client"),
					Server:                M.ParseSocksaddrHostPort("server.test", loopback.address.Port),
					NATTraversalPort:      loopback.natTraversalPort,
					TCPEncapsulation:      tcpEncapsulation,
					TCPPort:               loopback.tcpPort,
					LocalID:               "client.test",
					RemoteID:              "server.test",
					Authentication:        ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
					Dialer:                dialer,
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
				configuration := waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
				expectedConservativeMTU := ikev2.TunnelMTU(true, tcpEncapsulation)
				if configuration.MTU > expectedConservativeMTU+40 {
					t.Fatalf("unexpected proxied domain MTU: %d", configuration.MTU)
				}
				exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 128))
				request := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8105, 11, make([]byte, 128))
				buffer := buf.NewSize(ikev2.PacketFrontHeadroom + len(request) + ikev2.PacketRearHeadroom)
				buffer.Advance(ikev2.PacketFrontHeadroom)
				common.Must1(buffer.Write(request))
				err = client.WriteDataPacketBuffers([]*buf.Buffer{buffer})
				if err != nil {
					t.Fatalf("write proxied data buffer: %v", err)
				}
				received, err := readServerDataPacket(ctx, server)
				if err != nil {
					t.Fatalf("read proxied data buffer at server: %v", err)
				}
				if parsed, _, _, parseErr := parseICMPEchoPacket(received); parseErr != nil || parsed.sequence != 11 {
					t.Fatalf("unexpected proxied data buffer at server: seq=%d err=%v", parsed.sequence, parseErr)
				}

				beforeMigration := len(dialer.destinations())
				client.UpdateNetwork()
				deadline := time.Now().Add(5 * time.Second)
				for len(dialer.destinations()) <= beforeMigration {
					if time.Now().After(deadline) {
						t.Fatal("proxied client did not dial a MOBIKE replacement path")
					}
					time.Sleep(15 * time.Millisecond)
				}
				for _, destination := range dialer.destinations() {
					if destination.Fqdn != "server.test" {
						t.Fatalf("proxied client dialed %v instead of server.test", destination)
					}
				}
				exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 2, make([]byte, 128))

				client.Suspend()
				waitServerRouteRemoved(t, server, clientAddress, 3*time.Second)

				client.Resume()
				waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
				exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 3, make([]byte, 128))

				err = client.Close()
				if err != nil {
					t.Fatalf("close client: %v", err)
				}
				waitServerRouteRemoved(t, server, clientAddress, 3*time.Second)
			})
		}
	}
}

func waitServerRouteRemoved(t *testing.T, server *ikev2.Server, address netip.Addr, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for serverRouteExists(server, address) {
		if time.Now().After(deadline) {
			t.Fatalf("server did not delete session for %s after client DELETE", address)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func (d *portMappingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.dialed = append(d.dialed, destination)
	mapped, hasMapping := d.portMap[destination.Addr][destination.Port]
	d.access.Unlock()
	blocked := d.blockedNet.Load()
	if blocked == 4 && destination.Addr.Is4() || blocked == 6 && destination.Addr.Is6() {
		return nil, E.New("network family blocked: ", destination)
	}
	if hasMapping {
		destination = mapped
	}
	return N.SystemDialer.DialContext(ctx, network, destination)
}

func (d *portMappingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func (d *portMappingDialer) snapshotDialed() []M.Socksaddr {
	d.access.Lock()
	defer d.access.Unlock()
	return slices.Clone(d.dialed)
}

func TestClientDualStackDialing(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	blackholeSocket, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	t.Cleanup(func() { _ = blackholeSocket.Close() })
	blackholePort := M.SocksaddrFromNet(blackholeSocket.LocalAddr()).Port

	clientAddress := netip.MustParseAddr("10.183.0.2")
	serverAddress := netip.MustParseAddr("10.183.0.1")
	loopback := listenLoopbackServer(t, false)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "server"),
		LocalID:          "server.test",
		PresharedKey:     []byte(tcpEncapsulationPSK),
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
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

	ipv6Candidate := netip.IPv6Loopback()
	ipv4Candidate := netip.MustParseAddr("127.0.0.1")
	dialer := &portMappingDialer{
		portMap: map[netip.Addr]map[uint16]M.Socksaddr{
			ipv6Candidate: {
				500:  M.SocksaddrFrom(ipv6Candidate, blackholePort),
				4500: M.SocksaddrFrom(ipv6Candidate, blackholePort),
			},
			ipv4Candidate: {
				500:  loopback.address,
				4500: M.SocksaddrFrom(ipv4Candidate, loopback.natTraversalPort),
			},
		},
	}

	configurations := make(chan ikev2.TunnelConfiguration, 2)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "client"),
		Server:           M.ParseSocksaddrHostPort("dualstack.test", 500),
		NATTraversalPort: 4500,
		LocalID:          "client.test",
		RemoteID:         "server.test",
		Authentication:   ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		Timing: ikev2.TimingOptions{
			RetransmissionDelays: []time.Duration{40 * time.Millisecond, 60 * time.Millisecond},
		},
		Dialer: dialer,
		LookupAddresses: func(_ context.Context, domain string) ([]netip.Addr, error) {
			if domain != "dualstack.test" {
				return nil, E.New("unexpected domain: ", domain)
			}
			return []netip.Addr{ipv6Candidate, ipv4Candidate}, nil
		},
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

	dialed := dialer.snapshotDialed()
	if len(dialed) < 3 {
		t.Fatalf("expected blackhole attempt followed by IPv4 init + port float, got: %v", dialed)
	}
	if dialed[0] != M.SocksaddrFrom(ipv6Candidate, 500) {
		t.Fatalf("expected first attempt to try IPv6 candidate, got: %v", dialed[0])
	}
	if dialed[1] != M.SocksaddrFrom(ipv4Candidate, 500) {
		t.Fatalf("expected second attempt to rotate to IPv4 candidate, got: %v", dialed[1])
	}
	if dialed[2] != M.SocksaddrFrom(ipv4Candidate, 4500) {
		t.Fatalf("expected intra-handshake port float to stay pinned to IPv4 candidate, got: %v", dialed[2])
	}
}

func TestClientCrossFamilyMOBIKE(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	ikeIPv4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen IPv4 IKE: %v", err)
	}
	t.Cleanup(func() { _ = ikeIPv4.Close() })
	nattIPv4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen IPv4 NAT-T: %v", err)
	}
	t.Cleanup(func() { _ = nattIPv4.Close() })
	nattPort := M.SocksaddrFromNet(nattIPv4.LocalAddr()).Port
	nattIPv6, err := net.ListenPacket("udp6", M.SocksaddrFrom(netip.IPv6Loopback(), nattPort).String())
	if err != nil {
		t.Skipf("unable to bind matching IPv6 NAT-T port %d: %v", nattPort, err)
	}
	t.Cleanup(func() { _ = nattIPv6.Close() })
	oneWayIPv4, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen one-way UDP: %v", err)
	}
	t.Cleanup(func() { _ = oneWayIPv4.Close() })
	oneWayPort := M.SocksaddrFromNet(oneWayIPv4.LocalAddr()).Port
	oneWayUpstream, err := net.DialUDP("udp4", nil, nattIPv4.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("dial one-way upstream UDP: %v", err)
	}
	t.Cleanup(func() { _ = oneWayUpstream.Close() })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, _, readErr := oneWayIPv4.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			_, _ = oneWayUpstream.Write(buffer[:n])
		}
	}()

	clientAddress := netip.MustParseAddr("10.184.0.2")
	serverAddress := netip.MustParseAddr("10.184.0.1")
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:      ctx,
		Logger:       newTestLogger(t, "server"),
		LocalID:      "server.test",
		PresharedKey: []byte(tcpEncapsulationPSK),
		AddressPools: []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:       []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Timing: ikev2.TimingOptions{
			RetransmissionDelays: []time.Duration{40 * time.Millisecond, 80 * time.Millisecond},
		},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	err = server.Start(ikev2.ServerTransportOptions{
		PacketConns: []ikev2.ServerPacketConn{
			{Conn: ikeIPv4},
			{Conn: nattIPv4, NATTraversal: true},
			{Conn: nattIPv6, NATTraversal: true},
		},
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}

	var blackholeOldIPv4 atomic.Bool
	dialer := &portMappingDialer{
		portMap: map[netip.Addr]map[uint16]M.Socksaddr{},
	}
	configurations := make(chan ikev2.TunnelConfiguration, 4)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "client"),
		Server:           M.ParseSocksaddrHostPort("mobike.test", M.SocksaddrFromNet(ikeIPv4.LocalAddr()).Port),
		NATTraversalPort: nattPort,
		LocalID:          "client.test",
		RemoteID:         "server.test",
		Authentication:   ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		Timing: ikev2.TimingOptions{
			DPDInterval:          80 * time.Millisecond,
			RetransmissionDelays: []time.Duration{40 * time.Millisecond, 80 * time.Millisecond},
		},
		Dialer: dialer,
		LookupAddresses: func(_ context.Context, _ string) ([]netip.Addr, error) {
			if blackholeOldIPv4.Load() {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.IPv6Loopback()}, nil
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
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
	ipv4Config := waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	if ipv4Config.MTU != ikev2.MaxTunnelMTU() {
		t.Fatalf("expected IPv4 UDP AEAD MTU %d, got %d", ikev2.MaxTunnelMTU(), ipv4Config.MTU)
	}
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))

	dialer.access.Lock()
	dialer.portMap[netip.MustParseAddr("127.0.0.1")] = map[uint16]M.Socksaddr{
		nattPort: M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), oneWayPort),
	}
	dialer.access.Unlock()
	blackholeOldIPv4.Store(true)
	client.UpdateNetwork()

	var ipv6Config ikev2.TunnelConfiguration
	select {
	case ipv6Config = <-configurations:
	case <-ctx.Done():
		t.Fatal("timed out waiting for cross-family IPv4 -> IPv6 MOBIKE MTU update")
	}
	if ipv6Config.MTU != ipv4Config.MTU-20 {
		t.Fatalf("expected IPv6 MOBIKE MTU %d (IPv4 MTU %d - 20), got %d", ipv4Config.MTU-20, ipv4Config.MTU, ipv6Config.MTU)
	}
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 2, make([]byte, 64))
}
