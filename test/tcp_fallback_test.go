package test

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type udpBlackholeDialer struct {
	blackhole netip.AddrPort
	access    sync.Mutex
	networks  []string
}

func (d *udpBlackholeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.networks = append(d.networks, network)
	d.access.Unlock()
	if network == N.NetworkUDP {
		destination = M.SocksaddrFromNetIP(d.blackhole)
	}
	return N.SystemDialer.DialContext(ctx, network, destination)
}

func (d *udpBlackholeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func (d *udpBlackholeDialer) dialedNetworks() []string {
	d.access.Lock()
	defer d.access.Unlock()
	return slices.Clone(d.networks)
}

func TestClientTCPFallback(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	blackhole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	t.Cleanup(func() { _ = blackhole.Close() })
	clientAddress := netip.MustParseAddr("10.217.0.2")
	serverAddress := netip.MustParseAddr("10.217.0.1")
	loopback := listenRecordingLoopbackServer(t, true)
	server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
		options: ikev2.ServerOptions{
			LocalID:        "server.test",
			Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		},
		clientAddress: clientAddress,
		serverAddress: serverAddress,
	}, loopback.transport)
	dialer := &udpBlackholeDialer{blackhole: M.SocksaddrFromNet(blackhole.LocalAddr()).Unwrap().AddrPort()}
	clientOptions := ikev2.ClientOptions{
		LocalID:        "client.test",
		RemoteID:       "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		TCPFallback:    true,
		Dialer:         dialer,
		Timing: ikev2.TimingOptions{
			RetransmissionDelays: []time.Duration{
				200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond,
				1600 * time.Millisecond, 3200 * time.Millisecond, 6400 * time.Millisecond,
			},
		},
	}
	started := time.Now()
	client, events := newLoopbackTestClient(t, ctx, loopback.loopbackServer, clientOptions)
	event := waitForTunnelConfigurationEvent(t, client, events, 20*time.Second)
	if event.Reason != ikev2.TunnelConfigurationEventInitial {
		t.Fatalf("expected an initial configuration event, got %s", event.Reason)
	}
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Fatalf("TCP fallback took %s; the UDP attempt must be cut short", elapsed)
	}
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))

	networks := dialer.dialedNetworks()
	if len(networks) < 2 || networks[0] != N.NetworkUDP || networks[len(networks)-1] != N.NetworkTCP {
		t.Fatalf("expected UDP attempts followed by TCP, dialed %v", networks)
	}
	if received := len(loopback.ike.snapshot()) + len(loopback.natTraversal.snapshot()); received != 0 {
		t.Fatalf("blackholed UDP still reached the server %d times", received)
	}
	status := client.Status()
	if !status.Ready || status.Transport != ikev2.TransportTCP {
		t.Fatalf("expected a ready TCP session after fallback, got %+v", status)
	}
	expectedRemote := netip.AddrPortFrom(loopback.address.Addr, loopback.tcpPort)
	if status.RemoteAddress != expectedRemote {
		t.Fatalf("expected the TCP remote address %s, got %s", expectedRemote, status.RemoteAddress)
	}
	if status.TerminalError != nil {
		t.Fatalf("fallback left a terminal error: %v", status.TerminalError)
	}
}

func TestClientWithoutTCPFallbackStaysOnUDP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	blackhole, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole: %v", err)
	}
	t.Cleanup(func() { _ = blackhole.Close() })
	loopback := listenLoopbackServer(t, true)
	startLoopbackTestServer(t, ctx, loopbackServerSetup{
		options: ikev2.ServerOptions{
			LocalID:        "server.test",
			Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		},
		clientAddress: netip.MustParseAddr("10.217.1.2"),
		serverAddress: netip.MustParseAddr("10.217.1.1"),
	}, loopback.transport)
	dialer := &udpBlackholeDialer{blackhole: M.SocksaddrFromNet(blackhole.LocalAddr()).Unwrap().AddrPort()}
	client, _ := newLoopbackTestClient(t, ctx, loopback, ikev2.ClientOptions{
		LocalID:        "client.test",
		RemoteID:       "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		Dialer:         dialer,
		Timing: ikev2.TimingOptions{
			RetransmissionDelays: []time.Duration{200 * time.Millisecond, 400 * time.Millisecond},
		},
	})
	assertClientNeverReady(t, client, 4*time.Second)
	if networks := dialer.dialedNetworks(); slices.Contains(networks, N.NetworkTCP) {
		t.Fatalf("client without TCPFallback dialed TCP: %v", networks)
	}
}
