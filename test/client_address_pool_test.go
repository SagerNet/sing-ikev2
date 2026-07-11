package test

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

func TestClientRetriesExhaustedAddressPool(t *testing.T) {
	t.Parallel()
	clientAddress := netip.MustParseAddr("10.154.0.2")
	serverAddress := netip.MustParseAddr("10.154.0.1")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	loopback := listenLoopbackServer(t, false)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          ctx,
		LocalID:          "server.test",
		PresharedKey:     []byte(strongSwanInteropPSK),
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
	clients := make([]*ikev2.Client, 2)
	configurations := make([]chan ikev2.TunnelConfiguration, len(clients))
	for i := range clients {
		configurations[i] = make(chan ikev2.TunnelConfiguration, 1)
		clients[i], err = ikev2.NewClient(ikev2.ClientOptions{
			Logger:           newTestLogger(t, "client"),
			Context:          ctx,
			Server:           loopback.address,
			NATTraversalPort: loopback.natTraversalPort,
			LocalID:          "client" + strconv.Itoa(i) + ".test",
			RemoteID:         "server.test",
			Authentication: ikev2.ClientAuthenticationOptions{
				PresharedKey: []byte(strongSwanInteropPSK),
			},
			OnTunnelConfiguration: recordTunnelConfigurations(configurations[i]),
		})
		if err != nil {
			t.Fatalf("create IKEv2 client %d: %v", i, err)
		}
		client := clients[i]
		t.Cleanup(func() {
			closeError := client.Close()
			if closeError != nil {
				t.Errorf("close IKEv2 client: %v", closeError)
			}
		})
	}
	err = clients[0].Start()
	if err != nil {
		t.Fatalf("start the first IKEv2 client: %v", err)
	}
	waitForTunnelConfiguration(t, clients[0], configurations[0], 10*time.Second)
	err = clients[1].Start()
	if err != nil {
		t.Fatalf("start the second IKEv2 client: %v", err)
	}
	waitContext, cancelWait := context.WithTimeout(ctx, 2500*time.Millisecond)
	err = clients[1].WaitReady(waitContext)
	cancelWait()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait for the second client while the address pool is exhausted: %v", err)
	}
	err = clients[0].Close()
	if err != nil {
		t.Fatalf("close the first IKEv2 client: %v", err)
	}
	waitForTunnelConfiguration(t, clients[1], configurations[1], 15*time.Second)
	exchangeTunnelEcho(t, clients[1], server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 16))
}

func TestServerAddressPoolAndMTU(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	serverIPv4 := netip.MustParseAddr("10.174.0.1")
	clientIPv4 := netip.MustParseAddr("10.174.0.2")
	serverIPv6 := netip.MustParseAddr("fd00:174::1")
	clientIPv6 := netip.MustParseAddr("fd00:174::2")
	loopback := listenLoopbackServer(t, false)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:      ctx,
		Logger:       newTestLogger(t, "server"),
		LocalID:      "server.test",
		PresharedKey: []byte(tcpEncapsulationPSK),
		MTU:          8800,
		AddressPools: []netip.Prefix{
			netip.MustParsePrefix("10.174.0.0/29"),
			netip.MustParsePrefix("fd00:174::/64"),
		},
		LocalAddress: []netip.Prefix{
			netip.MustParsePrefix("10.174.0.1/29"),
			netip.MustParsePrefix("fd00:174::1/64"),
		},
		Routes: []netip.Prefix{
			netip.MustParsePrefix("10.174.0.0/29"),
			netip.MustParsePrefix("fd00:174::/64"),
		},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	t.Cleanup(func() { _ = server.Close() })
	if server.Contains(serverIPv4) || server.Contains(serverIPv6) {
		t.Fatal("server.Contains matched reserved local address")
	}
	if server.Contains(netip.MustParseAddr("10.174.0.0")) || server.Contains(netip.MustParseAddr("10.174.0.7")) || server.Contains(netip.MustParseAddr("fd00:174::")) {
		t.Fatal("server.Contains matched network or broadcast address")
	}
	if !server.Contains(clientIPv4) || !server.Contains(clientIPv6) {
		t.Fatal("server.Contains did not match usable client pool address")
	}
	err = server.Start(loopback.transport)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}

	var client *ikev2.Client
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err = ikev2.NewClient(ikev2.ClientOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "client"),
		Server:           loopback.address,
		NATTraversalPort: loopback.natTraversalPort,
		MTU:              8800,
		RemoteID:         "server.test",
		Authentication:   ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		OnTunnelConfiguration: func(configuration ikev2.TunnelConfiguration) error {
			var assignedV4 netip.Addr
			for _, prefix := range configuration.Addresses {
				if prefix.Addr().Is4() {
					assignedV4 = prefix.Addr()
				}
			}
			firstOutbound := buildICMPEchoRequest(t, assignedV4, serverIPv4, 0x7e00, 100, make([]byte, 32))
			writeErr := writeClientDataPacket(client, firstOutbound)
			if writeErr != nil {
				return writeErr
			}
			firstInbound := buildICMPEchoRequest(t, serverIPv4, assignedV4, 0x7e00, 101, make([]byte, 32))
			writeErr = writeServerDataPacket(server, firstInbound)
			if writeErr != nil {
				return writeErr
			}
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
	configuration := waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	if configuration.MTU != 8800 {
		t.Fatalf("expected ClientOptions.MTU override 8800, got %d", configuration.MTU)
	}
	var assignedV4, assignedV6 netip.Prefix
	for _, prefix := range configuration.Addresses {
		if prefix.Addr().Is4() {
			assignedV4 = prefix
		} else {
			assignedV6 = prefix
		}
	}
	if assignedV4 != netip.MustParsePrefix("10.174.0.2/32") {
		t.Fatalf("expected IPv4 /32 pool allocation 10.174.0.2/32, got %s", assignedV4)
	}
	if assignedV6 != netip.MustParsePrefix("fd00:174::2/128") {
		t.Fatalf("expected IPv6 /128 pool allocation fd00:174::2/128, got %s", assignedV6)
	}
	if serverMTU, loaded := server.SessionMTU(assignedV4.Addr()); !loaded || serverMTU != 8800 {
		t.Fatalf("expected server.SessionMTU(%s) = (8800, true), got (%d, %v)", assignedV4.Addr(), serverMTU, loaded)
	}
	if serverMTU, loaded := server.SessionMTU(assignedV6.Addr()); !loaded || serverMTU != 8800 {
		t.Fatalf("expected server.SessionMTU(%s) = (8800, true), got (%d, %v)", assignedV6.Addr(), serverMTU, loaded)
	}
	if _, loaded := server.SessionMTU(serverIPv4); loaded {
		t.Fatal("expected server.SessionMTU on unassigned address to return false")
	}

	firstAtServer, err := readServerDataPacket(ctx, server)
	if err != nil {
		t.Fatalf("first outbound packet sent inside OnTunnelConfiguration was dropped: %v", err)
	}
	echoOut, _, _, err := parseICMPEchoPacket(firstAtServer)
	if err != nil || echoOut.sequence != 100 {
		t.Fatalf("unexpected first outbound packet: seq=%d err=%v", echoOut.sequence, err)
	}
	firstAtClient, err := readClientDataPacket(ctx, client)
	if err != nil {
		t.Fatalf("first inbound packet sent during OnTunnelConfiguration was dropped: %v", err)
	}
	echoIn, _, _, err := parseICMPEchoPacket(firstAtClient)
	if err != nil || echoIn.sequence != 101 {
		t.Fatalf("unexpected first inbound packet: seq=%d err=%v", echoIn.sequence, err)
	}

	oversizedClient := buildICMPEchoRequest(t, assignedV4.Addr(), serverIPv4, 0x7e01, 1, make([]byte, 8801-28))
	err = client.WriteDataPackets([][]byte{oversizedClient})
	if err != nil {
		t.Fatalf("write oversized client packet: %v", err)
	}
	exactClient := buildICMPEchoRequest(t, assignedV4.Addr(), serverIPv4, 0x7e01, 2, make([]byte, 8800-28))
	err = client.WriteDataPackets([][]byte{exactClient})
	if err != nil {
		t.Fatalf("write exact-MTU client packet: %v", err)
	}
	receivedServer, err := readServerDataPacket(ctx, server)
	if err != nil {
		t.Fatalf("read server packet: %v", err)
	}
	echoServer, _, _, err := parseICMPEchoPacket(receivedServer)
	if err != nil || echoServer.sequence != 2 || len(receivedServer) != 8800 {
		t.Fatalf("expected sequence 2 jumbo packet of 8800 bytes, got seq=%d len=%d err=%v", echoServer.sequence, len(receivedServer), err)
	}

	oversizedServer := buildICMPEchoRequest(t, serverIPv4, assignedV4.Addr(), 0x7e02, 3, make([]byte, 8801-28))
	_, err = server.WriteDataPacketsByDestination([][]byte{oversizedServer})
	if err != nil {
		t.Fatalf("write oversized server packet: %v", err)
	}
	exactServer := buildICMPEchoRequest(t, serverIPv4, assignedV4.Addr(), 0x7e02, 4, make([]byte, 8800-28))
	_, err = server.WriteDataPacketsByDestination([][]byte{exactServer})
	if err != nil {
		t.Fatalf("write exact-MTU server packet: %v", err)
	}
	receivedClient, err := readClientDataPacket(ctx, client)
	if err != nil {
		t.Fatalf("read client packet: %v", err)
	}
	echoClient, _, _, err := parseICMPEchoPacket(receivedClient)
	if err != nil || echoClient.sequence != 4 || len(receivedClient) != 8800 {
		t.Fatalf("expected sequence 4 jumbo packet of 8800 bytes, got seq=%d len=%d err=%v", echoClient.sequence, len(receivedClient), err)
	}
}
