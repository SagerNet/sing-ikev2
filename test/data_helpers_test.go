package test

import (
	"bytes"
	"context"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type testOutboundQueue struct {
	write func(buffers []*buf.Buffer)
}

func newTestOutboundQueue(write func(buffers []*buf.Buffer)) ikev2.OutboundQueue {
	return &testOutboundQueue{write: write}
}

func (q *testOutboundQueue) WriteBuffers(buffers []*buf.Buffer) {
	q.write(buffers)
}

func (q *testOutboundQueue) Close() error {
	return nil
}

type pendingDataPackets struct {
	access  sync.Mutex
	packets [][]byte
}

var (
	serverPendingDataPackets sync.Map
	clientPendingDataPackets sync.Map
)

func readPendingDataPacket[T any](
	ctx context.Context,
	registry *sync.Map,
	owner *T,
	read func(ctx context.Context) ([]*buf.Buffer, error),
) ([]byte, error) {
	key := weak.Make(owner)
	loaded, existed := registry.LoadOrStore(key, &pendingDataPackets{})
	if !existed {
		runtime.AddCleanup(owner, func(cleanupKey weak.Pointer[T]) {
			registry.Delete(cleanupKey)
		}, key)
	}
	pending := loaded.(*pendingDataPackets)
	pending.access.Lock()
	if len(pending.packets) > 0 {
		packet := pending.packets[0]
		pending.packets = pending.packets[1:]
		pending.access.Unlock()
		return packet, nil
	}
	pending.access.Unlock()
	buffers, err := read(ctx)
	if err != nil {
		return nil, err
	}
	packets := make([][]byte, len(buffers))
	for i, buffer := range buffers {
		packets[i] = append([]byte(nil), buffer.Bytes()...)
	}
	buf.ReleaseMulti(buffers)
	pending.access.Lock()
	pending.packets = append(pending.packets, packets[1:]...)
	pending.access.Unlock()
	return packets[0], nil
}

func readServerDataPacket(ctx context.Context, server *ikev2.Server) ([]byte, error) {
	return readPendingDataPacket(ctx, &serverPendingDataPackets, server, server.ReadDataPackets)
}

func readClientDataPacket(ctx context.Context, client *ikev2.Client) ([]byte, error) {
	return readPendingDataPacket(ctx, &clientPendingDataPackets, client, client.ReadDataPackets)
}

func rejectedPacketError(rejected ikev2.RejectedPacket) error {
	switch rejected.Reason {
	case ikev2.PacketRejectNoRoute:
		return E.New("packet rejected: no route")
	case ikev2.PacketRejectTooBig:
		return E.New("packet rejected: exceeds tunnel MTU ", rejected.MTU)
	default:
		return E.New("packet rejected: reason ", rejected.Reason)
	}
}

func writeServerDataPacket(server *ikev2.Server, packet []byte) error {
	rejected, err := server.WriteDataPacketsByDestination([][]byte{packet})
	if err != nil {
		return err
	}
	if len(rejected) > 0 {
		return rejectedPacketError(rejected[0])
	}
	return nil
}

func writeClientDataPacket(client *ikev2.Client, packet []byte) error {
	rejected, err := client.WriteDataPackets([][]byte{packet})
	if err != nil {
		return err
	}
	if len(rejected) > 0 {
		return rejectedPacketError(rejected[0])
	}
	return nil
}

func writeClientDataPackets(client *ikev2.Client, packets [][]byte) error {
	rejected, err := client.WriteDataPackets(packets)
	if err != nil {
		return err
	}
	if len(rejected) > 0 {
		return rejectedPacketError(rejected[0])
	}
	return nil
}

func serverRouteExists(server *ikev2.Server, destination netip.Addr) bool {
	if destination.Is4() {
		probe := make(header.IPv4, header.IPv4MinimumSize)
		probe.Encode(&header.IPv4Fields{TotalLength: header.IPv4MinimumSize, DstAddr: destination})
		return server.RouteOutbound(probe) != nil
	}
	probe := make(header.IPv6, header.IPv6MinimumSize)
	probe.Encode(&header.IPv6Fields{DstAddr: destination})
	return server.RouteOutbound(probe) != nil
}

func recordTunnelConfigurations(configurations chan<- ikev2.TunnelConfiguration) func(ikev2.TunnelConfigurationEvent) error {
	return func(event ikev2.TunnelConfigurationEvent) error {
		select {
		case configurations <- event.Configuration:
		default:
		}
		return nil
	}
}

func recordTunnelConfigurationEvents(events chan<- ikev2.TunnelConfigurationEvent) func(ikev2.TunnelConfigurationEvent) error {
	return func(event ikev2.TunnelConfigurationEvent) error {
		select {
		case events <- event:
		default:
		}
		return nil
	}
}

func waitForTunnelConfiguration(
	t *testing.T,
	client *ikev2.Client,
	configurations <-chan ikev2.TunnelConfiguration,
	timeout time.Duration,
) ikev2.TunnelConfiguration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var configuration ikev2.TunnelConfiguration
	select {
	case configuration = <-configurations:
	case <-ctx.Done():
		t.Fatal("time out waiting for a tunnel configuration")
	}
	err := client.WaitReady(ctx)
	if err != nil {
		t.Fatalf("wait for the client to become ready after a tunnel configuration: %v", err)
	}
	return configuration
}

func waitForSessionConfiguration(
	t *testing.T,
	client *ikev2.Client,
	events <-chan ikev2.TunnelConfigurationEvent,
	timeout time.Duration,
) ikev2.TunnelConfiguration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for {
		select {
		case event := <-events:
			if !isSessionConfigurationEvent(event) {
				continue
			}
			err := client.WaitReady(ctx)
			if err != nil {
				t.Fatalf("wait for the client to become ready after a %s configuration: %v", event.Reason, err)
			}
			return event.Configuration
		case <-ctx.Done():
			t.Fatal("time out waiting for a new session configuration")
			return ikev2.TunnelConfiguration{}
		}
	}
}

func isSessionConfigurationEvent(event ikev2.TunnelConfigurationEvent) bool {
	return event.Reason == ikev2.TunnelConfigurationEventInitial || event.Reason == ikev2.TunnelConfigurationEventReestablishment
}

func assertNoNewSession(t *testing.T, events <-chan ikev2.TunnelConfigurationEvent, message string) {
	t.Helper()
	for {
		select {
		case event := <-events:
			if isSessionConfigurationEvent(event) {
				t.Fatalf("%s (%s configuration event)", message, event.Reason)
			}
		default:
			return
		}
	}
}

func waitForTunnelConfigurationEvent(
	t *testing.T,
	client *ikev2.Client,
	events <-chan ikev2.TunnelConfigurationEvent,
	timeout time.Duration,
) ikev2.TunnelConfigurationEvent {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var event ikev2.TunnelConfigurationEvent
	select {
	case event = <-events:
	case <-ctx.Done():
		t.Fatal("time out waiting for a tunnel configuration event")
	}
	err := client.WaitReady(ctx)
	if err != nil {
		t.Fatalf("wait for the client to become ready after a tunnel configuration event: %v", err)
	}
	return event
}

type expectedRejectedPacket struct {
	reason ikev2.PacketRejectReason
	packet []byte
	mtu    uint32
}

func assertRejectedPackets(t *testing.T, rejected []ikev2.RejectedPacket, expected []expectedRejectedPacket) {
	t.Helper()
	if len(rejected) != len(expected) {
		t.Fatalf("expected %d rejected packets, got %d", len(expected), len(rejected))
	}
	for index := range expected {
		if rejected[index].Reason != expected[index].reason {
			t.Fatalf("rejected packet %d: expected reason %d, got %d", index, expected[index].reason, rejected[index].Reason)
		}
		if !bytes.Equal(rejected[index].Packet, expected[index].packet) {
			t.Fatalf("rejected packet %d does not carry the original packet", index)
		}
		if expected[index].reason == ikev2.PacketRejectTooBig && rejected[index].MTU != expected[index].mtu {
			t.Fatalf("rejected packet %d: expected MTU %d, got %d", index, expected[index].mtu, rejected[index].MTU)
		}
	}
}
