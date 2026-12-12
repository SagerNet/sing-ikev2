package test

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const chaCha20Poly1305PSK = "sing-ikev2-chacha20-poly1305"

func TestStrongSwanClientToServerChaCha20Poly1305(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	clientAddress := netip.MustParseAddr("10.134.0.2")
	serverAddress := netip.MustParseAddr("10.134.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(chaCha20Poly1305PSK)},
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
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "chacha20-client",
		TemplateName: "chacha20-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          chaCha20Poly1305PSK,
		},
		UserspaceESP: true,
	})
	strongSwanClient.initiate(t)
	strongSwanClient.waitForNegotiatedAlgorithms(t,
		"CHACHA20_POLY1305/PRF_HMAC_SHA2_256/MODP_2048",
		"ESP:CHACHA20_POLY1305",
	)
	ping := strongSwanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read server inner packet: %v", err)
	}
	request, _, _, err := parseICMPEchoPacket(dataPacket)
	if err != nil {
		t.Fatalf("parse strongSwan ICMP echo request: %v", err)
	}
	if request.reply || request.sourceAddress != clientAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected strongSwan ICMP echo request: %+v", request)
	}
	err = writeServerDataPacket(server, buildICMPEchoReply(t, dataPacket))
	if err != nil {
		t.Fatalf("write server inner packet: %v", err)
	}
	ping.wait(t)
	strongSwanClient.assertNATTOnly(t)
}

func TestClientToStrongSwanServerChaCha20Poly1305(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	clientAddress := netip.MustParsePrefix("10.135.0.2/32")
	serverRoute := netip.MustParsePrefix("10.135.0.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "chacha20-server",
		TemplateName: "chacha20-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverRoute.String(),
			AddressPool:          clientAddress.String(),
			PresharedKey:         chaCha20Poly1305PSK,
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
		UserspaceESP:        true,
	})
	clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  clientContext,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		Dialer:   &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress},
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(chaCha20Poly1305PSK),
		},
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
	configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	if !slices.Contains(configuration.Addresses, clientAddress) {
		t.Fatalf("strongSwan did not assign expected client address: %+v", configuration.Addresses)
	}
	strongSwanServer.waitForInstalledChild(t)
	strongSwanServer.waitForNegotiatedAlgorithms(t,
		"CHACHA20_POLY1305/PRF_HMAC_SHA2_256/MODP_2048",
		"ESP:CHACHA20_POLY1305",
	)
	request := buildICMPEchoRequest(t,
		clientAddress.Addr(),
		serverRoute.Addr(),
		0x1c20,
		1,
		[]byte("sing-ikev2-chacha20-poly1305"),
	)
	err = writeClientDataPacket(client, request)
	if err != nil {
		t.Fatalf("write client inner packet: %v", err)
	}
	readContext, cancelRead := context.WithTimeout(clientContext, 15*time.Second)
	reply, err := readClientDataPacket(readContext, client)
	cancelRead()
	if err != nil {
		t.Fatalf("read client inner packet: %v", err)
	}
	err = validateICMPEchoReply(request, reply)
	if err != nil {
		t.Fatalf("validate strongSwan ICMP echo reply: %v", err)
	}
	strongSwanServer.assertNATTOnly(t)
}
