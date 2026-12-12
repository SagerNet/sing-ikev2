package test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const splitDNSPSK = "sing-ikev2-split-dns"

func TestLibreswanClientToServerSplitDNS(t *testing.T) {
	t.Parallel()
	requireLibreswanInterop(t)
	clientAddress := netip.MustParseAddr("10.133.0.2")
	serverAddress := netip.MustParseAddr("10.133.0.1")
	dnsServer := netip.MustParseAddr("10.133.0.53")
	searchDomains := []string{"internal.test", "sub.corp.test"}
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(libreswanInteropPSK)},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		DNS:              []netip.Addr{dnsServer},
		SplitDNSDomains:  searchDomains,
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
	libreswanClient := startLibreswanContainer(t, libreswanContainerOptions{
		NameSuffix:   "split-dns-client",
		TemplateName: "split-dns-client.conf.tmpl",
		TemplateData: libreswanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          libreswanInteropPSK,
		},
	})
	libreswanClient.initiate(t)
	ping := libreswanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read server inner packet: %v", err)
	}
	err = writeServerDataPacket(server, buildICMPEchoReply(t, dataPacket))
	if err != nil {
		t.Fatalf("write server inner packet: %v", err)
	}
	ping.wait(t)
	daemonLog := readLibreswanDaemonLog(t, libreswanClient)
	for domainIndex := range searchDomains {
		expected := "received INTERNAL_DNS_DOMAIN: " + searchDomains[domainIndex]
		if !strings.Contains(daemonLog, expected) {
			t.Fatalf("Libreswan did not accept split DNS domain %s:\n%s", searchDomains[domainIndex], splitDNSLibreswanEvidence(daemonLog))
		}
	}
	expectedSystemConfiguration := "up-client PLUTO_PEER_DNS_INFO='" + dnsServer.String() +
		"' PLUTO_PEER_DOMAIN_INFO='" + strings.Join(searchDomains, " ") + "'"
	systemConfiguration := waitForLibreswanSystemConfiguration(t, libreswanClient, expectedSystemConfiguration)
	t.Logf("Libreswan applied split DNS configuration: %s", strings.TrimSpace(systemConfiguration))
}

func readLibreswanDaemonLog(t *testing.T, client *libreswanContainer) string {
	t.Helper()
	daemonLog, readError := os.ReadFile(client.daemonLogPath)
	if readError != nil {
		t.Fatalf("read Libreswan daemon log: %v", readError)
	}
	return string(daemonLog)
}

func waitForLibreswanSystemConfiguration(t *testing.T, client *libreswanContainer, expected string) string {
	t.Helper()
	updownPath := filepath.Join(client.logsDirectory, "updown.env")
	deadline := time.Now().Add(10 * time.Second)
	lastContent := ""
	for time.Now().Before(deadline) {
		content, readError := os.ReadFile(updownPath)
		if readError == nil {
			lastContent = string(content)
			if strings.Contains(lastContent, expected) {
				return lastContent
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("Libreswan did not apply the split DNS configuration %q:\n%s", expected, lastContent)
	return ""
}

func splitDNSLibreswanEvidence(daemonLog string) string {
	selected := make([]string, 0, 8)
	for line := range strings.Lines(daemonLog) {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "DNS") || strings.Contains(line, "domain") || strings.Contains(line, "CP ") {
			selected = append(selected, line)
		}
	}
	return strings.Join(selected, "\n")
}

func TestClientToStrongSwanServerSplitDNS(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	clientAddress := netip.MustParsePrefix("10.132.0.2/32")
	serverRoute := netip.MustParsePrefix("10.132.0.1/32")
	dnsServer := netip.MustParseAddr("10.132.0.53")
	searchDomains := []string{"internal.test", "sub.corp.test"}
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "split-dns-server",
		TemplateName: "split-dns-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: strings.Join([]string{serverRoute.String(), netip.PrefixFrom(dnsServer, 32).String()}, ", "),
			AddressPool:          clientAddress.String(),
			PresharedKey:         splitDNSPSK,
			DNSServer:            dnsServer.String(),
			DNSDomains:           strings.Join(searchDomains, ", "),
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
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
			PresharedKey: []byte(splitDNSPSK),
		},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create IKEv2 client: %v", err)
	}
	t.Cleanup(func() {
		closeErr := client.Close()
		if closeErr != nil {
			t.Errorf("close IKEv2 client: %v", closeErr)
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
	if !slices.Contains(configuration.DNS, dnsServer) {
		t.Fatalf("strongSwan did not assign expected DNS server: %+v", configuration.DNS)
	}
	if !slices.Equal(configuration.SplitDNSDomains, searchDomains) {
		t.Fatalf("strongSwan did not assign expected split DNS domains: %+v", configuration.SplitDNSDomains)
	}
	strongSwanServer.waitForInstalledChild(t)
	request := buildICMPEchoRequest(t,
		clientAddress.Addr(),
		serverRoute.Addr(),
		0x1332,
		1,
		[]byte("sing-ikev2-split-dns"),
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

func TestClientToServerSplitDNS(t *testing.T) {
	t.Parallel()
	searchDomains := []string{"internal.test", "sub.corp.test"}
	for _, testCase := range []struct {
		name                  string
		addressPools          []netip.Prefix
		routes                []netip.Prefix
		dnsServers            []netip.Addr
		expectedDNS           []netip.Addr
		expectedSearchDomains []string
		echoDestination       netip.Addr
	}{
		{
			name: "RetainMatchingAddressFamilyAndResponderSelectors",
			addressPools: []netip.Prefix{
				netip.MustParsePrefix("10.134.0.2/32"),
			},
			routes: []netip.Prefix{
				netip.MustParsePrefix("10.134.0.0/24"),
				netip.MustParsePrefix("fd00:134::/64"),
			},
			dnsServers: []netip.Addr{
				netip.MustParseAddr("10.134.0.53"),
				netip.MustParseAddr("10.134.1.53"),
				netip.MustParseAddr("fd00:134::53"),
			},
			expectedDNS:           []netip.Addr{netip.MustParseAddr("10.134.0.53")},
			expectedSearchDomains: searchDomains,
			echoDestination:       netip.MustParseAddr("10.134.0.1"),
		},
		{
			name: "ClearSplitDNSDomainsWithoutUsableDNS",
			addressPools: []netip.Prefix{
				netip.MustParsePrefix("10.134.2.2/32"),
			},
			routes: []netip.Prefix{
				netip.MustParsePrefix("10.134.2.1/32"),
				netip.MustParsePrefix("fd00:134:2::/64"),
			},
			dnsServers: []netip.Addr{
				netip.MustParseAddr("10.134.2.53"),
				netip.MustParseAddr("fd00:134:2::53"),
			},
			echoDestination: netip.MustParseAddr("10.134.2.1"),
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			t.Cleanup(cancel)
			loopback := listenLoopbackServer(t, false)
			server, err := ikev2.NewServer(ikev2.ServerOptions{
				Context:          ctx,
				Logger:           newTestLogger(t, "server"),
				LocalID:          "server.test",
				Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(splitDNSPSK)},
				AddressPools:     testCase.addressPools,
				Routes:           testCase.routes,
				DNS:              testCase.dnsServers,
				SplitDNSDomains:  searchDomains,
				NewOutboundQueue: newTestOutboundQueue,
			})
			if err != nil {
				t.Fatalf("create IKEv2 server: %v", err)
			}
			t.Cleanup(func() {
				closeErr := server.Close()
				if closeErr != nil {
					t.Errorf("close IKEv2 server: %v", closeErr)
				}
			})
			err = server.Start(loopback.transport)
			if err != nil {
				t.Fatalf("start IKEv2 server: %v", err)
			}
			configurations := make(chan ikev2.TunnelConfiguration, 1)
			client, err := ikev2.NewClient(ikev2.ClientOptions{
				Context:          ctx,
				Logger:           newTestLogger(t, "client"),
				Server:           loopback.address,
				NATTraversalPort: loopback.natTraversalPort,
				LocalID:          "client.test",
				RemoteID:         "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{
					PresharedKey: []byte(splitDNSPSK),
				},
				OnTunnelConfiguration: recordTunnelConfigurations(configurations),
			})
			if err != nil {
				t.Fatalf("create IKEv2 client: %v", err)
			}
			t.Cleanup(func() {
				closeErr := client.Close()
				if closeErr != nil {
					t.Errorf("close IKEv2 client: %v", closeErr)
				}
			})
			err = client.Start()
			if err != nil {
				t.Fatalf("start IKEv2 client: %v", err)
			}
			configuration := waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
			if !slices.Equal(configuration.DNS, testCase.expectedDNS) {
				t.Fatalf("unexpected tunnel DNS servers: got %+v, want %+v", configuration.DNS, testCase.expectedDNS)
			}
			if !slices.Equal(configuration.SplitDNSDomains, testCase.expectedSearchDomains) {
				t.Fatalf("unexpected tunnel split DNS domains: got %+v, want %+v", configuration.SplitDNSDomains, testCase.expectedSearchDomains)
			}
			for _, route := range configuration.Routes {
				if route.Addr().Is6() {
					t.Fatalf("server pushed an IPv6 route to a client assigned only IPv4: %+v", configuration.Routes)
				}
			}
			exchangeTunnelEcho(t, client, server, ctx, ctx, configuration.Addresses[0].Addr(), testCase.echoDestination, 1, []byte("sing-ikev2-split-dns"))
		})
	}
}
