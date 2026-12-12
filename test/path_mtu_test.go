package test

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type packetTooBigDialer struct {
	limit    atomic.Int32
	rejected atomic.Int32
}

func (d *packetTooBigDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil || network != N.NetworkUDP {
		return conn, err
	}
	return &packetTooBigConn{Conn: conn, dialer: d}, nil
}

func (d *packetTooBigDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

type packetTooBigConn struct {
	net.Conn
	dialer *packetTooBigDialer
}

func (c *packetTooBigConn) Write(packet []byte) (int, error) {
	limit := int(c.dialer.limit.Load())
	if limit > 0 && len(packet) > limit && len(packet) >= 8 && binary.BigEndian.Uint32(packet[0:4]) != 0 {
		c.dialer.rejected.Add(1)
		return 0, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("write", N.ErrPacketTooBig)}
	}
	return c.Conn.Write(packet)
}

func (c *packetTooBigConn) Upstream() any {
	return c.Conn
}

func TestClientPathMTUFromPacketTooBig(t *testing.T) {
	t.Parallel()
	const outerPayloadLimit = 1260
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.216.0.2")
	serverAddress := netip.MustParseAddr("10.216.0.1")
	loopback := listenLoopbackServer(t, false)
	server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
		options: ikev2.ServerOptions{
			LocalID:        "server.test",
			Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		},
		clientAddress: clientAddress,
		serverAddress: serverAddress,
	}, loopback.transport)
	dialer := &packetTooBigDialer{}
	client, events := newLoopbackTestClient(t, ctx, loopback, ikev2.ClientOptions{
		LocalID:        "client.test",
		RemoteID:       "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		Dialer:         dialer,
	})
	initial := waitForSessionConfiguration(t, client, events, 10*time.Second)
	if initial.MTU <= outerPayloadLimit {
		t.Fatalf("initial tunnel MTU %d is already below the simulated path limit", initial.MTU)
	}
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
	dialer.limit.Store(outerPayloadLimit)

	mtu := initial.MTU
	var pathMTUEvents int
	drainPathMTUEvents := func(idle time.Duration) {
		for {
			select {
			case event := <-events:
				if event.Reason != ikev2.TunnelConfigurationEventPathMTU {
					t.Fatalf("expected only path_mtu events after EMSGSIZE, got %s", event.Reason)
				}
				if event.Configuration.MTU >= initial.MTU {
					t.Fatalf("path_mtu event did not lower the MTU: %d -> %d", initial.MTU, event.Configuration.MTU)
				}
				if event.Configuration.RemoteAddress != initial.RemoteAddress || len(event.Configuration.Addresses) != len(initial.Addresses) {
					t.Fatalf("path_mtu event changed more than the MTU: %+v -> %+v", initial, event.Configuration)
				}
				pathMTUEvents++
				mtu = event.Configuration.MTU
			case <-time.After(idle):
				return
			}
		}
	}
	delivered := false
	for attempt := uint16(1); attempt <= 16 && !delivered; attempt++ {
		request := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x6d00, attempt, make([]byte, int(mtu)-28))
		rejected, err := client.WriteDataPackets([][]byte{request})
		if err != nil && !N.IsPacketTooBig(err) {
			t.Fatalf("write path MTU probe: %v", err)
		}
		if len(rejected) > 0 {
			if len(rejected) != 1 || rejected[0].Reason != ikev2.PacketRejectTooBig || rejected[0].MTU >= mtu {
				t.Fatalf("unexpected rejection of a %d-byte probe: %+v", mtu, rejected)
			}
			mtu = rejected[0].MTU
			continue
		}
		readContext, cancelRead := context.WithTimeout(ctx, 500*time.Millisecond)
		received, readError := readServerDataPacket(readContext, server)
		cancelRead()
		if readError == nil {
			if len(received) != int(mtu) {
				t.Fatalf("server received %d bytes, expected a %d-byte probe", len(received), mtu)
			}
			delivered = true
			break
		}
		drainPathMTUEvents(time.Second)
	}
	if pathMTUEvents == 0 {
		drainPathMTUEvents(2 * time.Second)
	}
	if !delivered {
		t.Fatalf("no probe fitting the lowered path MTU was delivered (last MTU %d, %d EMSGSIZE)", mtu, dialer.rejected.Load())
	}
	if pathMTUEvents == 0 {
		t.Fatal("client lowered the MTU without a path_mtu event")
	}
	if dialer.rejected.Load() == 0 {
		t.Fatal("the simulated path never reported EMSGSIZE")
	}
	if status := client.Status(); status.Configuration.MTU != mtu {
		t.Fatalf("status MTU %d does not follow the path_mtu event %d", status.Configuration.MTU, mtu)
	}
	oversized := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x6d01, 1, make([]byte, int(mtu)-27))
	rejected, err := client.WriteDataPackets([][]byte{oversized})
	if err != nil {
		t.Fatalf("write oversized packet: %v", err)
	}
	assertRejectedPackets(t, rejected, []expectedRejectedPacket{{reason: ikev2.PacketRejectTooBig, packet: oversized, mtu: mtu}})
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 2, make([]byte, int(mtu)-28))
}

type rejectedPacketRecorder struct {
	access  sync.Mutex
	packets []ikev2.RejectedPacket
	updated chan struct{}
}

func (r *rejectedPacketRecorder) record(packets []ikev2.RejectedPacket) {
	r.access.Lock()
	for _, packet := range packets {
		packet.Packet = append([]byte(nil), packet.Packet...)
		r.packets = append(r.packets, packet)
	}
	r.access.Unlock()
	select {
	case r.updated <- struct{}{}:
	default:
	}
}

func (r *rejectedPacketRecorder) wait(t *testing.T, count int, timeout time.Duration) []ikev2.RejectedPacket {
	t.Helper()
	deadline := time.After(timeout)
	for {
		r.access.Lock()
		if len(r.packets) >= count {
			packets := append([]ikev2.RejectedPacket(nil), r.packets...)
			r.access.Unlock()
			return packets
		}
		r.access.Unlock()
		select {
		case <-r.updated:
		case <-deadline:
			t.Fatalf("expected %d rejected packets from the outbound queue", count)
			return nil
		}
	}
}

func TestServerOutboundQueueRejectsOversizedPackets(t *testing.T) {
	t.Parallel()
	const serverMTU = 1280
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.216.1.2")
	serverAddress := netip.MustParseAddr("10.216.1.1")
	outsideAddress := netip.MustParseAddr("10.216.1.3")
	recorder := &rejectedPacketRecorder{updated: make(chan struct{}, 1)}
	loopback := listenLoopbackServer(t, false)
	serverOptions := ikev2.ServerOptions{
		LocalID:           "server.test",
		Authentication:    ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		MTU:               serverMTU,
		OnRejectedPackets: recorder.record,
	}
	server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
		options:       serverOptions,
		clientAddress: clientAddress,
		serverAddress: serverAddress,
	}, loopback.transport)
	client, events := newLoopbackTestClient(t, ctx, loopback, ikev2.ClientOptions{
		LocalID:        "client.test",
		RemoteID:       "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
	})
	waitForSessionConfiguration(t, client, events, 10*time.Second)
	if server.RouteOutbound(buildICMPEchoRequest(t, serverAddress, outsideAddress, 0x6e00, 1, nil)) != nil {
		t.Fatal("RouteOutbound returned a queue for an unassigned address")
	}

	oversized := buildICMPEchoRequest(t, serverAddress, clientAddress, 0x6e00, 1, make([]byte, serverMTU-27))
	fitting := buildICMPEchoRequest(t, serverAddress, clientAddress, 0x6e00, 2, make([]byte, serverMTU-28))
	queue := server.RouteOutbound(oversized)
	if queue == nil {
		t.Fatal("RouteOutbound returned no queue for the assigned client address")
	}
	queue.WriteBuffers(newTestServerPacketBuffers(serverOptions, [][]byte{oversized, fitting}))
	rejected := recorder.wait(t, 1, 5*time.Second)
	assertRejectedPackets(t, rejected, []expectedRejectedPacket{{reason: ikev2.PacketRejectTooBig, packet: oversized, mtu: serverMTU}})
	readContext, cancelRead := context.WithTimeout(ctx, 5*time.Second)
	received, err := readClientDataPacket(readContext, client)
	cancelRead()
	if err != nil {
		t.Fatalf("read the fitting packet behind a rejected one: %v", err)
	}
	if len(received) != len(fitting) {
		t.Fatalf("client received %d bytes, expected %d", len(received), len(fitting))
	}
}

func newTestServerPacketBuffers(options ikev2.ServerOptions, packets [][]byte) []*buf.Buffer {
	frontHeadroom, rearHeadroom := options.DataPacketHeadroom()
	return common.Map(packets, func(packet []byte) *buf.Buffer {
		buffer := buf.NewSize(frontHeadroom + len(packet) + rearHeadroom)
		buffer.Advance(frontHeadroom)
		common.Must1(buffer.Write(packet))
		return buffer
	})
}
