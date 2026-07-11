package test

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type loopbackSourceDialer struct{}

func (loopbackSourceDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	dialer := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	return dialer.DialContext(ctx, "udp4", destination.String())
}

func (loopbackSourceDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func findInterfaceIPv4(t *testing.T) netip.Addr {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("list interface addresses: %v", err)
	}
	for _, address := range addresses {
		prefix, isPrefix := address.(*net.IPNet)
		if !isPrefix {
			continue
		}
		candidate, loaded := netip.AddrFromSlice(prefix.IP.To4())
		if loaded && candidate.IsGlobalUnicast() {
			return candidate
		}
	}
	t.Skip("no non-loopback IPv4 interface address")
	return netip.Addr{}
}

func TestServerRepliesFromDestinationAddress(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name          string
		network       string
		listenAddress string
	}{
		{name: "ipv4-socket", network: "udp4", listenAddress: "0.0.0.0:0"},
		{name: "dual-stack-socket", network: "udp", listenAddress: "[::]:0"},
	}
	for index, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			clientAddress := netip.AddrFrom4([4]byte{10, 157, byte(index), 2})
			serverAddress := netip.AddrFrom4([4]byte{10, 157, byte(index), 1})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			t.Cleanup(cancel)
			ikePacketConn, err := net.ListenPacket(testCase.network, testCase.listenAddress)
			if err != nil {
				t.Fatalf("listen for IKE: %v", err)
			}
			t.Cleanup(func() { _ = ikePacketConn.Close() })
			natTraversalPacketConn, err := net.ListenPacket(testCase.network, testCase.listenAddress)
			if err != nil {
				t.Fatalf("listen for NAT-T: %v", err)
			}
			t.Cleanup(func() { _ = natTraversalPacketConn.Close() })
			interfaceAddress := findInterfaceIPv4(t)
			var dynamicServerHeadroom atomic.Int64
			dynamicServerHeadroom.Store(96)
			server, err := ikev2.NewServer(ikev2.ServerOptions{
				Logger:           newTestLogger(t, "server"),
				Context:          ctx,
				LocalID:          "server.test",
				PresharedKey:     []byte(strongSwanInteropPSK),
				AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
				Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
				NewOutboundQueue: newTestOutboundQueue,
				IncomingPacketHeadroom: func() int {
					return int(dynamicServerHeadroom.Load())
				},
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
			err = server.Start(ikev2.ServerTransportOptions{
				PacketConns: []ikev2.ServerPacketConn{
					{Conn: ikePacketConn},
					{Conn: natTraversalPacketConn, NATTraversal: true},
				},
			})
			if err != nil {
				t.Fatalf("start IKEv2 server: %v", err)
			}
			configurations := make(chan ikev2.TunnelConfiguration, 1)
			client, err := ikev2.NewClient(ikev2.ClientOptions{
				Logger:           newTestLogger(t, "client"),
				Context:          ctx,
				Server:           M.SocksaddrFrom(interfaceAddress, M.SocksaddrFromNet(ikePacketConn.LocalAddr()).Port),
				NATTraversalPort: M.SocksaddrFromNet(natTraversalPacketConn.LocalAddr()).Port,
				LocalID:          "client.test",
				RemoteID:         "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{
					PresharedKey: []byte(strongSwanInteropPSK),
				},
				Dialer:                loopbackSourceDialer{},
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

			const batchCount = 8
			requests := make([][]byte, batchCount)
			for i := range batchCount {
				requests[i] = buildICMPEchoRequest(t, clientAddress, serverAddress, 0x8200, uint16(i+1), make([]byte, 48))
			}
			err = client.WriteDataPackets(requests)
			if err != nil {
				t.Fatalf("write client batch: %v", err)
			}
			var replies [][]byte
			for len(replies) < batchCount {
				buffers, readErr := server.ReadDataPackets(ctx)
				if readErr != nil {
					t.Fatalf("read server batch: %v", readErr)
				}
				for _, buffer := range buffers {
					if buffer.Start() < 96 {
						buffer.Release()
						t.Fatalf("wildcard PKTINFO inbound buffer has %d headroom, want >= 96", buffer.Start())
					}
					replies = append(replies, buildICMPEchoReply(t, buffer.Bytes()))
				}
				buf.ReleaseMulti(buffers)
			}
			misses, err := server.WriteDataPacketsByDestination(replies)
			if err != nil || len(misses) != 0 {
				t.Fatalf("write server sticky batch: misses=%d err=%v", len(misses), err)
			}
			receivedCount := 0
			for receivedCount < batchCount {
				buffers, readErr := client.ReadDataPackets(ctx)
				if readErr != nil {
					t.Fatalf("read client sticky batch: %v", readErr)
				}
				receivedCount += len(buffers)
				buf.ReleaseMulti(buffers)
			}
		})
	}
}
