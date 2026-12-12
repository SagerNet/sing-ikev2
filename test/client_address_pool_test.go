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
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(strongSwanInteropPSK)},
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
	if terminalError := clients[1].Status().TerminalError; terminalError != nil {
		t.Fatalf("an exhausted address pool must be retryable, got terminal error: %v", terminalError)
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
	for _, testCase := range []struct {
		name      string
		clientMTU uint32
		serverMTU uint32
	}{
		{name: "jumbo", clientMTU: 8800, serverMTU: 8800},
		{name: "below_default", clientMTU: 1300, serverMTU: 1200},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			testServerAddressPoolAndMTU(t, testCase.clientMTU, testCase.serverMTU)
		})
	}
}

func testServerAddressPoolAndMTU(t *testing.T, clientMTU uint32, serverMTU uint32) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	serverIPv4 := netip.MustParseAddr("10.174.0.1")
	clientIPv4 := netip.MustParseAddr("10.174.0.2")
	serverIPv6 := netip.MustParseAddr("fd00:174::1")
	clientIPv6 := netip.MustParseAddr("fd00:174::2")
	loopback := listenLoopbackServer(t, false)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:        ctx,
		Logger:         newTestLogger(t, "server"),
		LocalID:        "server.test",
		Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
		MTU:            serverMTU,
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
	if server.Contains(clientIPv4) || server.Contains(clientIPv6) {
		t.Fatal("server.Contains matched a pool address that is not assigned to a session")
	}
	err = server.Start(loopback.transport)
	if err != nil {
		t.Fatalf("start server: %v", err)
	}

	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:               ctx,
		Logger:                newTestLogger(t, "client"),
		Server:                loopback.address,
		NATTraversalPort:      loopback.natTraversalPort,
		MTU:                   clientMTU,
		RemoteID:              "server.test",
		Authentication:        ikev2.ClientAuthenticationOptions{PresharedKey: []byte(tcpEncapsulationPSK)},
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
	if configuration.MTU != clientMTU {
		t.Fatalf("expected ClientOptions.MTU %d, got %d", clientMTU, configuration.MTU)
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
	if !server.Contains(assignedV4.Addr()) || !server.Contains(assignedV6.Addr()) {
		t.Fatal("server.Contains did not match the addresses assigned to the session")
	}

	exchangeTunnelEcho(t, client, server, ctx, ctx, assignedV4.Addr(), serverIPv4, 1, make([]byte, 32))

	oversizedClient := buildICMPEchoRequest(t, assignedV4.Addr(), serverIPv4, 0x7e01, 1, make([]byte, int(clientMTU)+1-28))
	rejected, err := client.WriteDataPackets([][]byte{oversizedClient})
	if err != nil {
		t.Fatalf("write oversized client packet: %v", err)
	}
	assertRejectedPackets(t, rejected, []expectedRejectedPacket{{reason: ikev2.PacketRejectTooBig, packet: oversizedClient, mtu: clientMTU}})
	exactClient := buildICMPEchoRequest(t, assignedV4.Addr(), serverIPv4, 0x7e01, 2, make([]byte, int(clientMTU)-28))
	err = writeClientDataPacket(client, exactClient)
	if err != nil {
		t.Fatalf("write exact-MTU client packet: %v", err)
	}
	receivedServer, err := readServerDataPacket(ctx, server)
	if err != nil {
		t.Fatalf("read server packet: %v", err)
	}
	echoServer, _, _, err := parseICMPEchoPacket(receivedServer)
	if err != nil || echoServer.sequence != 2 || len(receivedServer) != int(clientMTU) {
		t.Fatalf("expected sequence 2 packet of %d bytes, got seq=%d len=%d err=%v", clientMTU, echoServer.sequence, len(receivedServer), err)
	}

	oversizedServer := buildICMPEchoRequest(t, serverIPv4, assignedV4.Addr(), 0x7e02, 3, make([]byte, int(serverMTU)+1-28))
	rejected, err = server.WriteDataPacketsByDestination([][]byte{oversizedServer})
	if err != nil {
		t.Fatalf("write oversized server packet: %v", err)
	}
	assertRejectedPackets(t, rejected, []expectedRejectedPacket{{reason: ikev2.PacketRejectTooBig, packet: oversizedServer, mtu: serverMTU}})
	exactServer := buildICMPEchoRequest(t, serverIPv4, assignedV4.Addr(), 0x7e02, 4, make([]byte, int(serverMTU)-28))
	err = writeServerDataPacket(server, exactServer)
	if err != nil {
		t.Fatalf("write exact-MTU server packet: %v", err)
	}
	receivedClient, err := readClientDataPacket(ctx, client)
	if err != nil {
		t.Fatalf("read client packet: %v", err)
	}
	echoClient, _, _, err := parseICMPEchoPacket(receivedClient)
	if err != nil || echoClient.sequence != 4 || len(receivedClient) != int(serverMTU) {
		t.Fatalf("expected sequence 4 packet of %d bytes, got seq=%d len=%d err=%v", serverMTU, echoClient.sequence, len(receivedClient), err)
	}
}
