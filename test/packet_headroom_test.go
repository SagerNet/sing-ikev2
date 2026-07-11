package test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type zeroCopyTracker struct {
	access        sync.Mutex
	backingArrays map[*byte]struct{}
}

type zeroCopyConn struct {
	net.Conn
	tracker *zeroCopyTracker
}

type zeroCopyDialer struct {
	tracker *zeroCopyTracker
}

type zeroCopyPacketConn struct {
	net.PacketConn
	tracker *zeroCopyTracker
}

type zeroCopyListener struct {
	net.Listener
	tracker *zeroCopyTracker
}

func backingArrayPointer(buffer *buf.Buffer) *byte {
	start := buffer.Start()
	raw := buffer.ExtendHeader(start)
	pointer := unsafe.SliceData(raw)
	buffer.Advance(start)
	return pointer
}

func (r *zeroCopyTracker) recordExpected(buffer *buf.Buffer) {
	r.access.Lock()
	r.backingArrays[backingArrayPointer(buffer)] = struct{}{}
	r.access.Unlock()
}

func (r *zeroCopyTracker) observe(buffer *buf.Buffer) {
	pointer := backingArrayPointer(buffer)
	r.access.Lock()
	delete(r.backingArrays, pointer)
	r.access.Unlock()
}

func (r *zeroCopyTracker) unmatchedCount() int {
	r.access.Lock()
	defer r.access.Unlock()
	return len(r.backingArrays)
}

func (c *zeroCopyConn) Upstream() any {
	return c.Conn
}

func (c *zeroCopyConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	c.tracker.observe(buffer)
	_, err := c.Conn.Write(buffer.Bytes())
	return err
}

func (c *zeroCopyConn) WriteVectorised(buffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(buffers)
	for _, buffer := range buffers {
		c.tracker.observe(buffer)
		_, err := c.Conn.Write(buffer.Bytes())
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *zeroCopyDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &zeroCopyConn{Conn: conn, tracker: d.tracker}, nil
}

func (d *zeroCopyDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func (c *zeroCopyPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, address, err := c.PacketConn.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	return M.SocksaddrFromNet(address).Unwrap(), nil
}

func (c *zeroCopyPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	c.tracker.observe(buffer)
	_, err := c.PacketConn.WriteTo(buffer.Bytes(), destination.UDPAddr())
	return err
}

func (l *zeroCopyListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &zeroCopyConn{Conn: conn, tracker: l.tracker}, nil
}

func TestPacketHeadroom(t *testing.T) {
	t.Parallel()
	for _, tcpEncapsulation := range []bool{false, true} {
		name := "UDP"
		if tcpEncapsulation {
			name = "TCP"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.MustParseAddr("10.181.0.2")
			serverAddress := netip.MustParseAddr("10.181.0.1")

			var clientIncomingHeadroom atomic.Int64
			var serverIncomingHeadroom atomic.Int64
			clientIncomingHeadroom.Store(64)
			serverIncomingHeadroom.Store(64)
			clientTracker := &zeroCopyTracker{backingArrays: make(map[*byte]struct{})}
			serverTracker := &zeroCopyTracker{backingArrays: make(map[*byte]struct{})}

			var transport ikev2.ServerTransportOptions
			var serverDestination M.Socksaddr
			var natTraversalPort uint16
			var tcpPort uint16
			if tcpEncapsulation {
				rawListener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen TCP: %v", err)
				}
				t.Cleanup(func() { _ = rawListener.Close() })
				tcpPort = M.SocksaddrFromNet(rawListener.Addr()).Port
				serverDestination = M.SocksaddrFromNet(rawListener.Addr()).Unwrap()
				transport.TCPListener = &zeroCopyListener{
					Listener: rawListener,
					tracker:  serverTracker,
				}
			} else {
				ikeConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen IKE UDP: %v", err)
				}
				t.Cleanup(func() { _ = ikeConn.Close() })
				nattConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen NAT-T UDP: %v", err)
				}
				t.Cleanup(func() { _ = nattConn.Close() })
				serverDestination = M.SocksaddrFromNet(ikeConn.LocalAddr()).Unwrap()
				natTraversalPort = M.SocksaddrFromNet(nattConn.LocalAddr()).Port
				transport.PacketConns = []ikev2.ServerPacketConn{
					{Conn: &zeroCopyPacketConn{PacketConn: ikeConn, tracker: serverTracker}},
					{Conn: &zeroCopyPacketConn{PacketConn: nattConn, tracker: serverTracker}, NATTraversal: true},
				}
			}

			server, err := ikev2.NewServer(ikev2.ServerOptions{
				Context:          ctx,
				Logger:           newTestLogger(t, "server"),
				LocalID:          "server.test",
				PresharedKey:     []byte(tcpEncapsulationPSK),
				AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
				Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
				NewOutboundQueue: newTestOutboundQueue,
				IncomingPacketHeadroom: func() int {
					return int(serverIncomingHeadroom.Load())
				},
			})
			if err != nil {
				t.Fatalf("create server: %v", err)
			}
			t.Cleanup(func() { _ = server.Close() })
			err = server.Start(transport)
			if err != nil {
				t.Fatalf("start server: %v", err)
			}

			configurations := make(chan ikev2.TunnelConfiguration, 4)
			client, err := ikev2.NewClient(ikev2.ClientOptions{
				Context:          ctx,
				Logger:           newTestLogger(t, "client"),
				Server:           serverDestination,
				NATTraversalPort: natTraversalPort,
				TCPEncapsulation: tcpEncapsulation,
				TCPPort:          tcpPort,
				LocalID:          "client.test",
				RemoteID:         "server.test",
				Authentication:   ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
				Dialer:           &zeroCopyDialer{tracker: clientTracker},
				IncomingPacketHeadroom: func() int {
					return int(clientIncomingHeadroom.Load())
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

			for stageIndex, dynamicHeadroom := range []int{64, 192} {
				if stageIndex > 0 {
					clientIncomingHeadroom.Store(int64(dynamicHeadroom))
					serverIncomingHeadroom.Store(int64(dynamicHeadroom))
					exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, uint16(stageIndex*10), make([]byte, 48))
				}
				sequence := uint16(stageIndex*10 + 1)

				request := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8100, sequence, make([]byte, 96))
				clientBuffer := buf.NewSize(ikev2.PacketFrontHeadroom + len(request) + ikev2.PacketRearHeadroom)
				clientBuffer.Advance(ikev2.PacketFrontHeadroom)
				common.Must1(clientBuffer.Write(request))
				clientTracker.recordExpected(clientBuffer)
				err = client.WriteDataPacketBuffers([]*buf.Buffer{clientBuffer})
				if err != nil {
					t.Fatalf("write zero-copy client buffer at headroom %d: %v", dynamicHeadroom, err)
				}

				serverBuffers, readErr := server.ReadDataPackets(ctx)
				if readErr != nil {
					t.Fatalf("read server packet at headroom %d: %v", dynamicHeadroom, readErr)
				}
				if len(serverBuffers) != 1 {
					buf.ReleaseMulti(serverBuffers)
					t.Fatalf("expected 1 server buffer, got %d", len(serverBuffers))
				}
				serverIn := serverBuffers[0]
				if serverIn.Start() < dynamicHeadroom {
					serverIn.Release()
					t.Fatalf("server inbound buffer has %d front headroom, want >= %d", serverIn.Start(), dynamicHeadroom)
				}
				_ = serverIn.ExtendHeader(dynamicHeadroom)
				serverIn.Advance(dynamicHeadroom)
				reply := buildICMPEchoReply(t, serverIn.Bytes())
				serverIn.Release()

				serverBuffer := buf.NewSize(ikev2.PacketFrontHeadroom + len(reply) + ikev2.PacketRearHeadroom)
				serverBuffer.Advance(ikev2.PacketFrontHeadroom)
				common.Must1(serverBuffer.Write(reply))
				serverTracker.recordExpected(serverBuffer)
				misses, writeErr := server.WriteDataPacketBuffersByDestination([]*buf.Buffer{serverBuffer})
				if writeErr != nil || len(misses) != 0 {
					t.Fatalf("write zero-copy server buffer at headroom %d: misses=%d err=%v", dynamicHeadroom, len(misses), writeErr)
				}

				clientBuffers, readErr := client.ReadDataPackets(ctx)
				if readErr != nil {
					t.Fatalf("read client packet at headroom %d: %v", dynamicHeadroom, readErr)
				}
				if len(clientBuffers) != 1 {
					buf.ReleaseMulti(clientBuffers)
					t.Fatalf("expected 1 client buffer, got %d", len(clientBuffers))
				}
				clientIn := clientBuffers[0]
				if clientIn.Start() < dynamicHeadroom {
					clientIn.Release()
					t.Fatalf("client inbound buffer has %d front headroom, want >= %d", clientIn.Start(), dynamicHeadroom)
				}
				_ = clientIn.ExtendHeader(dynamicHeadroom)
				clientIn.Advance(dynamicHeadroom)
				validateErr := validateICMPEchoReply(request, clientIn.Bytes())
				clientIn.Release()
				if validateErr != nil {
					t.Fatalf("validate echo reply at headroom %d: %v", dynamicHeadroom, validateErr)
				}
			}

			if clientTracker.unmatchedCount() != 0 {
				t.Fatalf("client reallocated %d buffers instead of preserving zero-copy backing slice", clientTracker.unmatchedCount())
			}
			if serverTracker.unmatchedCount() != 0 {
				t.Fatalf("server reallocated %d buffers instead of preserving zero-copy backing slice", serverTracker.unmatchedCount())
			}
		})
	}
}
