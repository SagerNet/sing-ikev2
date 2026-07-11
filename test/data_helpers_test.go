package test

import (
	"context"
	"encoding/binary"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common/buf"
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

func writeServerDataPacket(server *ikev2.Server, packet []byte) error {
	routeMisses, err := server.WriteDataPacketsByDestination([][]byte{packet})
	if err != nil {
		return err
	}
	if len(routeMisses) > 0 {
		return routeMisses[0]
	}
	return nil
}

func writeClientDataPacket(client *ikev2.Client, packet []byte) error {
	return client.WriteDataPackets([][]byte{packet})
}

func serverRouteExists(server *ikev2.Server, destination netip.Addr) bool {
	var probe []byte
	if destination.Is4() {
		probe = make([]byte, 20)
		probe[0] = 0x45
		binary.BigEndian.PutUint16(probe[2:4], 20)
		address := destination.As4()
		copy(probe[16:20], address[:])
	} else {
		probe = make([]byte, 40)
		probe[0] = 0x60
		address := destination.As16()
		copy(probe[24:40], address[:])
	}
	return server.RouteOutbound(probe) != nil
}

func recordTunnelConfigurations(configurations chan<- ikev2.TunnelConfiguration) func(ikev2.TunnelConfiguration) error {
	return func(configuration ikev2.TunnelConfiguration) error {
		select {
		case configurations <- configuration:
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
