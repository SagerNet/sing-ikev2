package test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type clientTCPStallRelay struct {
	listener net.Listener
	first    chan *net.TCPConn
	paused   chan struct{}
	stall    atomic.Bool
	wait     sync.WaitGroup
}

func startClientTCPStallRelay(t *testing.T, destination string) *clientTCPStallRelay {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen TCP backpressure relay: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	relay := &clientTCPStallRelay{
		listener: listener,
		first:    make(chan *net.TCPConn, 1),
		paused:   make(chan struct{}),
	}
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		relay.wait.Wait()
	})
	relay.wait.Go(func() {
		first := true
		for {
			incoming, acceptError := listener.Accept()
			if acceptError != nil {
				return
			}
			var dialer net.Dialer
			outgoing, dialError := dialer.DialContext(ctx, "tcp4", destination)
			if dialError != nil {
				_ = incoming.Close()
				continue
			}
			clientConn := incoming.(*net.TCPConn)
			bufferError := clientConn.SetReadBuffer(4096)
			if bufferError != nil {
				_ = incoming.Close()
				_ = outgoing.Close()
				return
			}
			stopOnCancel := context.AfterFunc(ctx, func() {
				_ = incoming.Close()
				_ = outgoing.Close()
			})
			stallable := first
			first = false
			if stallable {
				relay.first <- clientConn
			}
			relay.wait.Add(2)
			go func() {
				defer relay.wait.Done()
				defer stopOnCancel()
				defer incoming.Close()
				defer outgoing.Close()
				if stallable {
					_, _ = bufio.Copy(outgoing, &clientTCPStallReader{ctx: ctx, conn: clientConn, relay: relay})
				} else {
					_, _ = bufio.Copy(outgoing, incoming)
				}
			}()
			go func() {
				defer relay.wait.Done()
				defer incoming.Close()
				defer outgoing.Close()
				_, _ = bufio.Copy(incoming, outgoing)
			}()
		}
	})
	return relay
}

type clientTCPStallReader struct {
	ctx   context.Context
	conn  *net.TCPConn
	relay *clientTCPStallRelay
}

func (r *clientTCPStallReader) Read(packet []byte) (int, error) {
	for {
		if r.relay.stall.Load() {
			close(r.relay.paused)
			<-r.ctx.Done()
			return 0, r.ctx.Err()
		}
		n, readError := r.conn.Read(packet)
		if E.IsTimeout(readError) && r.relay.stall.Load() {
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, readError
	}
}

func (r *clientTCPStallReader) Upstream() any {
	return r.conn
}

func (r *clientTCPStallRelay) pause(t *testing.T) {
	t.Helper()
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case conn := <-r.first:
		r.stall.Store(true)
		deadlineError := conn.SetReadDeadline(time.Now())
		if deadlineError != nil {
			t.Fatalf("interrupt TCP relay read: %v", deadlineError)
		}
	case <-timer.C:
		t.Fatal("TCP relay did not accept the initial tunnel")
	}
	select {
	case <-r.paused:
	case <-timer.C:
		t.Fatal("TCP relay did not stop reading")
	}
}

func TestClientTCPLivenessDetectsStalledPath(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.157.0.2")
	serverAddress := netip.MustParseAddr("10.157.0.1")
	loopback := listenLoopbackServer(t, true)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "server"),
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32), netip.MustParsePrefix("10.157.0.3/32")},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create TCP liveness server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	err = server.Start(loopback.transport)
	if err != nil {
		t.Fatalf("start TCP liveness server: %v", err)
	}
	relay := startClientTCPStallRelay(t, M.SocksaddrFrom(loopback.address.Addr, loopback.tcpPort).String())
	relayAddress := M.SocksaddrFromNet(relay.listener.Addr()).Unwrap()
	configurations := make(chan ikev2.TunnelConfiguration, 4)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context: ctx,
		Timing: ikev2.TimingOptions{
			DPDInterval:          10 * time.Minute,
			RetransmissionDelays: []time.Duration{400 * time.Millisecond, 400 * time.Millisecond},
		},
		Logger:                newTestLogger(t, "client"),
		Server:                relayAddress,
		Transport:             ikev2.TransportTCP,
		LocalID:               "client.test",
		RemoteID:              "server.test",
		Authentication:        ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		Dialer:                N.SystemDialer,
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create TCP liveness client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	err = client.Start()
	if err != nil {
		t.Fatalf("start TCP liveness client: %v", err)
	}
	waitForTunnelConfiguration(t, client, configurations, 5*time.Second)
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
	relay.pause(t)
	stalledAt := time.Now()
	err = writeClientDataPacket(client, buildICMPEchoRequest(t, clientAddress, serverAddress, 0x7c03, 2, make([]byte, 64)))
	if err != nil {
		t.Fatalf("write packet into the stalled TCP path: %v", err)
	}
	reconnected := waitForTunnelConfiguration(t, client, configurations, 40*time.Second)
	t.Logf("client replaced the stalled TCP path after %s", time.Since(stalledAt))
	exchangeTunnelEcho(t, client, server, ctx, ctx, reconnected.Addresses[0].Addr(), serverAddress, 3, make([]byte, 64))
}
