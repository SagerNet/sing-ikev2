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
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	testOuterClientFrontHeadroom = 263
	testOuterClientRearHeadroom  = 32
	testOuterServerFrontHeadroom = 187
	testOuterServerRearHeadroom  = 48
)

type strictHeadroomTracker struct {
	access        sync.Mutex
	backingArrays map[*byte]struct{}
	violations    atomic.Int64
	writes        atomic.Int64
}

type strictHeadroomConn struct {
	net.Conn
	frontHeadroom int
	rearHeadroom  int
	tracker       *strictHeadroomTracker
}

type strictHeadroomDialer struct {
	frontHeadroom int
	rearHeadroom  int
	enabled       atomic.Bool
	tracker       *strictHeadroomTracker
}

type strictHeadroomPacketConn struct {
	net.PacketConn
	frontHeadroom int
	rearHeadroom  int
	tracker       *strictHeadroomTracker
}

type strictHeadroomListener struct {
	net.Listener
	frontHeadroom int
	rearHeadroom  int
	tracker       *strictHeadroomTracker
}

func backingArrayPointer(buffer *buf.Buffer) *byte {
	start := buffer.Start()
	raw := buffer.ExtendHeader(start)
	pointer := unsafe.SliceData(raw)
	buffer.Advance(start)
	return pointer
}

func (r *strictHeadroomTracker) recordExpected(buffer *buf.Buffer) {
	r.access.Lock()
	r.backingArrays[backingArrayPointer(buffer)] = struct{}{}
	r.access.Unlock()
}

func (r *strictHeadroomTracker) verifyAndTouch(buffer *buf.Buffer, frontHeadroom int, rearHeadroom int) (*byte, bool) {
	r.writes.Add(1)
	if buffer.Start() < frontHeadroom || buffer.FreeLen() < rearHeadroom {
		r.violations.Add(1)
		return nil, false
	}
	pointer := backingArrayPointer(buffer)
	header := buffer.ExtendHeader(frontHeadroom)
	for i := range header {
		header[i] = 0xa5
	}
	buffer.Advance(frontHeadroom)
	trailer := buffer.Extend(rearHeadroom)
	for i := range trailer {
		trailer[i] = 0x5a
	}
	buffer.Truncate(buffer.Len() - rearHeadroom)
	r.access.Lock()
	_, matched := r.backingArrays[pointer]
	if matched {
		delete(r.backingArrays, pointer)
	}
	r.access.Unlock()
	return pointer, matched
}

func (r *strictHeadroomTracker) unmatchedCount() int {
	r.access.Lock()
	defer r.access.Unlock()
	return len(r.backingArrays)
}

func (c *strictHeadroomConn) Upstream() any {
	return c.Conn
}

func (c *strictHeadroomConn) FrontHeadroom() int {
	return c.frontHeadroom
}

func (c *strictHeadroomConn) RearHeadroom() int {
	return c.rearHeadroom
}

func (c *strictHeadroomConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	c.tracker.verifyAndTouch(buffer, c.frontHeadroom, c.rearHeadroom)
	_, err := c.Conn.Write(buffer.Bytes())
	return err
}

func (c *strictHeadroomConn) WriteVectorised(buffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(buffers)
	for _, buffer := range buffers {
		c.tracker.verifyAndTouch(buffer, c.frontHeadroom, c.rearHeadroom)
		_, err := c.Conn.Write(buffer.Bytes())
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *strictHeadroomDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	if !d.enabled.Load() {
		return conn, nil
	}
	return &strictHeadroomConn{
		Conn:          conn,
		frontHeadroom: d.frontHeadroom,
		rearHeadroom:  d.rearHeadroom,
		tracker:       d.tracker,
	}, nil
}

func (d *strictHeadroomDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func (c *strictHeadroomPacketConn) FrontHeadroom() int {
	return c.frontHeadroom
}

func (c *strictHeadroomPacketConn) RearHeadroom() int {
	return c.rearHeadroom
}

func (c *strictHeadroomPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	n, address, err := c.PacketConn.ReadFrom(buffer.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	buffer.Truncate(n)
	return M.SocksaddrFromNet(address).Unwrap(), nil
}

func (c *strictHeadroomPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	c.tracker.verifyAndTouch(buffer, c.frontHeadroom, c.rearHeadroom)
	_, err := c.PacketConn.WriteTo(buffer.Bytes(), destination.UDPAddr())
	return err
}

func (l *strictHeadroomListener) FrontHeadroom() int {
	return l.frontHeadroom
}

func (l *strictHeadroomListener) RearHeadroom() int {
	return l.rearHeadroom
}

func (l *strictHeadroomListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &strictHeadroomConn{
		Conn:          conn,
		frontHeadroom: l.frontHeadroom,
		rearHeadroom:  l.rearHeadroom,
		tracker:       l.tracker,
	}, nil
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
			clientTracker := &strictHeadroomTracker{backingArrays: make(map[*byte]struct{})}
			serverTracker := &strictHeadroomTracker{backingArrays: make(map[*byte]struct{})}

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
				transport.TCPListener = &strictHeadroomListener{
					Listener:      rawListener,
					frontHeadroom: testOuterServerFrontHeadroom,
					rearHeadroom:  testOuterServerRearHeadroom,
					tracker:       serverTracker,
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
					{
						Conn: &strictHeadroomPacketConn{
							PacketConn:    ikeConn,
							frontHeadroom: testOuterServerFrontHeadroom,
							rearHeadroom:  testOuterServerRearHeadroom,
							tracker:       serverTracker,
						},
					},
					{
						Conn: &strictHeadroomPacketConn{
							PacketConn:    nattConn,
							frontHeadroom: testOuterServerFrontHeadroom,
							rearHeadroom:  testOuterServerRearHeadroom,
							tracker:       serverTracker,
						},
						NATTraversal: true,
					},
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
			expectedServerFront := ikev2.PacketFrontHeadroom + testOuterServerFrontHeadroom
			expectedServerRear := ikev2.PacketRearHeadroom + testOuterServerRearHeadroom
			if server.FrontHeadroom() != expectedServerFront || server.RearHeadroom() != expectedServerRear {
				t.Fatalf("unexpected server Start() headroom: got (%d, %d), want (%d, %d)",
					server.FrontHeadroom(), server.RearHeadroom(), expectedServerFront, expectedServerRear)
			}

			dialer := &strictHeadroomDialer{
				frontHeadroom: testOuterClientFrontHeadroom,
				rearHeadroom:  testOuterClientRearHeadroom,
				tracker:       clientTracker,
			}
			dialer.enabled.Store(true)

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
				Dialer:           dialer,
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
			configuration := waitForTunnelConfiguration(t, client, configurations, 10*time.Second)

			expectedClientFront := ikev2.PacketFrontHeadroom + testOuterClientFrontHeadroom
			expectedClientRear := ikev2.PacketRearHeadroom + testOuterClientRearHeadroom
			if configuration.FrontHeadroom != expectedClientFront || configuration.RearHeadroom != expectedClientRear {
				t.Fatalf("unexpected tunnel configuration headroom: got (%d, %d), want (%d, %d)",
					configuration.FrontHeadroom, configuration.RearHeadroom, expectedClientFront, expectedClientRear)
			}
			if client.FrontHeadroom() != expectedClientFront || client.RearHeadroom() != expectedClientRear {
				t.Fatalf("unexpected client headroom: got (%d, %d), want (%d, %d)",
					client.FrontHeadroom(), client.RearHeadroom(), expectedClientFront, expectedClientRear)
			}

			for stageIndex, dynamicHeadroom := range []int{64, 192} {
				if stageIndex > 0 {
					clientIncomingHeadroom.Store(int64(dynamicHeadroom))
					serverIncomingHeadroom.Store(int64(dynamicHeadroom))
					exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, uint16(stageIndex*10), make([]byte, 48))
				}
				sequence := uint16(stageIndex*10 + 1)

				request := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8100, sequence, make([]byte, 96))
				clientBuffer := buf.NewSize(client.FrontHeadroom() + len(request) + client.RearHeadroom())
				clientBuffer.Advance(client.FrontHeadroom())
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

				serverBuffer := buf.NewSize(server.FrontHeadroom() + len(reply) + server.RearHeadroom())
				serverBuffer.Advance(server.FrontHeadroom())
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

			if clientTracker.violations.Load() != 0 {
				t.Fatalf("client outer transport observed %d headroom violations", clientTracker.violations.Load())
			}
			if serverTracker.violations.Load() != 0 {
				t.Fatalf("server outer transport observed %d headroom violations", serverTracker.violations.Load())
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

func TestClientMOBIKEHeadroom(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.182.0.2")
	serverAddress := netip.MustParseAddr("10.182.0.1")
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

	tracker := &strictHeadroomTracker{backingArrays: make(map[*byte]struct{})}
	dialer := &strictHeadroomDialer{
		frontHeadroom: testOuterClientFrontHeadroom,
		rearHeadroom:  testOuterClientRearHeadroom,
		tracker:       tracker,
	}
	var deviceAccess sync.Mutex
	deviceFront := ikev2.PacketFrontHeadroom
	deviceRear := ikev2.PacketRearHeadroom
	configurations := make(chan ikev2.TunnelConfiguration, 4)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "client"),
		Server:           loopback.address,
		NATTraversalPort: loopback.natTraversalPort,
		LocalID:          "client.test",
		RemoteID:         "server.test",
		Authentication:   ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		Dialer:           dialer,
		OnTunnelConfiguration: func(configuration ikev2.TunnelConfiguration) error {
			deviceAccess.Lock()
			deviceFront = configuration.FrontHeadroom
			deviceRear = configuration.RearHeadroom
			deviceAccess.Unlock()
			configurations <- configuration
			return nil
		},
	})
	if err != nil {
		t.Fatalf("create client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	err = client.Start()
	if err != nil {
		t.Fatalf("start client: %v", err)
	}
	initialConfig := waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	if initialConfig.FrontHeadroom != ikev2.PacketFrontHeadroom || initialConfig.RearHeadroom != ikev2.PacketRearHeadroom {
		t.Fatalf("unexpected direct path headroom: (%d, %d)", initialConfig.FrontHeadroom, initialConfig.RearHeadroom)
	}

	stopDrain := make(chan struct{})
	var drainGroup sync.WaitGroup
	drainGroup.Go(func() {
		drainCtx, cancelDrain := context.WithCancel(ctx)
		go func() {
			<-stopDrain
			cancelDrain()
		}()
		for {
			buffers, readErr := server.ReadDataPackets(drainCtx)
			if readErr != nil {
				return
			}
			buf.ReleaseMulti(buffers)
		}
	})

	stopWriters := make(chan struct{})
	var writerGroup sync.WaitGroup
	writerGroup.Go(func() {
		payload := buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8200, 1, make([]byte, 48))
		for {
			select {
			case <-stopWriters:
				return
			default:
			}
			deviceAccess.Lock()
			buffer := buf.NewSize(deviceFront + len(payload) + deviceRear)
			buffer.Advance(deviceFront)
			common.Must1(buffer.Write(payload))
			_ = client.WriteDataPacketBuffers([]*buf.Buffer{buffer})
			deviceAccess.Unlock()
		}
	})

	dialer.enabled.Store(true)
	client.UpdateNetwork()

	var migratedConfig ikev2.TunnelConfiguration
	select {
	case migratedConfig = <-configurations:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for MOBIKE headroom update: %v", E.Cause(ctx.Err(), "wait updated configuration"))
	}
	close(stopWriters)
	writerGroup.Wait()
	close(stopDrain)
	drainGroup.Wait()

	expectedFront := ikev2.PacketFrontHeadroom + testOuterClientFrontHeadroom
	expectedRear := ikev2.PacketRearHeadroom + testOuterClientRearHeadroom
	if migratedConfig.FrontHeadroom != expectedFront || migratedConfig.RearHeadroom != expectedRear {
		t.Fatalf("unexpected migrated headroom: got (%d, %d), want (%d, %d)",
			migratedConfig.FrontHeadroom, migratedConfig.RearHeadroom, expectedFront, expectedRear)
	}
	if client.FrontHeadroom() != expectedFront || client.RearHeadroom() != expectedRear {
		t.Fatalf("client methods did not update headroom after MOBIKE: (%d, %d)", client.FrontHeadroom(), client.RearHeadroom())
	}
	if tracker.violations.Load() != 0 {
		t.Fatalf("proxied MOBIKE path observed %d headroom violations", tracker.violations.Load())
	}
}
