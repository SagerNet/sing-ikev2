package test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestClientCloseDeletesIKESA(t *testing.T) {
	t.Parallel()
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{})
	closeError := environment.client.Close()
	if closeError != nil {
		t.Fatalf("close IKEv2 client: %v", closeError)
	}
	environment.server.waitForNoSA(t)
}

func TestClientSuspendDuringTunnelConfigurationDeletesIKESA(t *testing.T) {
	t.Parallel()
	clientAddress := netip.MustParseAddr("10.163.0.2")
	serverAddress := netip.MustParseAddr("10.163.0.1")
	server := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "suspend-configuration",
		TemplateName: "client-lifecycle-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverAddress.String() + "/32",
			AddressPool:          clientAddress.String() + "/32",
			PresharedKey:         strongSwanInteropPSK,
		},
		InnerAddress:        serverAddress.String() + "/32",
		PublishDynamicPorts: true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	configured := make(chan struct{})
	var client *ikev2.Client
	client, createError := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  ctx,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(strongSwanInteropPSK),
		},
		Dialer: &clientLifecycleDialer{
			Dialer:      N.SystemDialer,
			ikeAddress:  server.ikeAddress,
			nattAddress: server.nattAddress,
		},
		OnTunnelConfiguration: func(ikev2.TunnelConfiguration) error {
			client.Suspend()
			close(configured)
			return nil
		},
	})
	if createError != nil {
		t.Fatalf("create IKEv2 client: %v", createError)
	}
	t.Cleanup(func() {
		closeError := client.Close()
		if closeError != nil {
			t.Errorf("close IKEv2 client: %v", closeError)
		}
	})
	startError := client.Start()
	if startError != nil {
		t.Fatalf("start IKEv2 client: %v", startError)
	}
	select {
	case <-configured:
	case <-ctx.Done():
		t.Fatalf("wait for the tunnel configuration: %v", ctx.Err())
	}
	server.waitForNoSA(t)
}

func TestServerCloseDeletesIKESA(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		PresharedKey:     []byte(strongSwanInteropPSK),
		AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.152.0.2/32")},
		Routes:           []netip.Prefix{netip.MustParsePrefix("10.152.0.1/32")},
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
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	client := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "client",
		TemplateName: "client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: "10.152.0.1/32",
			PresharedKey:          strongSwanInteropPSK,
		},
	})
	client.initiate(t)
	err = server.Close()
	if err != nil {
		t.Fatalf("close IKEv2 server: %v", err)
	}
	client.waitForNoSA(t)
}

func TestTCPClientCloseDeletesIKESA(t *testing.T) {
	t.Parallel()
	clientAddress := netip.MustParseAddr("10.153.0.2")
	serverAddress := netip.MustParseAddr("10.153.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	loopback := listenLoopbackServer(t, true)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		PresharedKey:     []byte(tcpEncapsulationPSK),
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
	clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:           newTestLogger(t, "client"),
		Context:          clientContext,
		Server:           loopback.address,
		TCPEncapsulation: true,
		TCPPort:          loopback.tcpPort,
		LocalID:          "client.test",
		RemoteID:         "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(tcpEncapsulationPSK),
		},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create IKEv2 client: %v", err)
	}
	err = client.Start()
	if err != nil {
		t.Fatalf("start IKEv2 client: %v", err)
	}
	waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	exchangeTunnelEcho(t, client, server, serverContext, clientContext, clientAddress, serverAddress, 1, make([]byte, 16))
	err = client.Close()
	if err != nil {
		t.Fatalf("close IKEv2 client: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for serverRouteExists(server, clientAddress) {
		if !time.Now().Before(deadline) {
			t.Fatal("IKEv2 server still routes to the closed TCP client")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
