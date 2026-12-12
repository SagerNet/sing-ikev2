package test

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestClientDefaultPresharedKeyIdentitiesCoexist(t *testing.T) {
	t.Parallel()
	serverAddress := netip.MustParseAddr("10.164.0.1")
	server := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "default-identity",
		TemplateName: "client-lifecycle-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverAddress.String() + "/32",
			AddressPool:          "10.164.0.2-10.164.0.3",
			PresharedKey:         strongSwanInteropPSK,
			ClientID:             "%any",
		},
		InnerAddress:        serverAddress.String() + "/32",
		PublishDynamicPorts: true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	clients := make([]*ikev2.Client, 2)
	clientAddresses := make([]netip.Addr, len(clients))
	for i := range clients {
		configurations := make(chan ikev2.TunnelConfiguration, 1)
		client, err := ikev2.NewClient(ikev2.ClientOptions{
			Logger:   newTestLogger(t, "client"),
			Context:  ctx,
			Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
			RemoteID: "server.test",
			Authentication: ikev2.ClientAuthenticationOptions{
				PresharedKey: []byte(strongSwanInteropPSK),
			},
			Dialer: &clientLifecycleDialer{
				Dialer:      N.SystemDialer,
				ikeAddress:  server.ikeAddress,
				nattAddress: server.nattAddress,
			},
			OnTunnelConfiguration: recordTunnelConfigurations(configurations),
		})
		if err != nil {
			t.Fatalf("create IKEv2 client %d: %v", i, err)
		}
		t.Cleanup(func() {
			closeError := client.Close()
			if closeError != nil {
				t.Errorf("close IKEv2 client: %v", closeError)
			}
		})
		err = client.Start()
		if err != nil {
			t.Fatalf("start IKEv2 client %d: %v", i, err)
		}
		configuration := waitForTunnelConfiguration(t, client, configurations, 15*time.Second)
		clients[i] = client
		clientAddresses[i] = configuration.Addresses[0].Addr()
	}
	for i, client := range clients {
		exchangeClientEcho(t, client, ctx, clientAddresses[i], serverAddress, i+1)
	}
}

func TestClientEAPMSCHAPv2ToStrongSwanServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	for _, testCase := range []struct {
		name               string
		withoutEAPIdentity bool
		clientAddress      netip.Prefix
		serverRoute        netip.Prefix
	}{
		{
			name:          "EAPIdentity",
			clientAddress: netip.MustParsePrefix("10.124.0.2/32"),
			serverRoute:   netip.MustParsePrefix("10.124.0.1/32"),
		},
		{
			name:               "WithoutEAPIdentity",
			withoutEAPIdentity: true,
			clientAddress:      netip.MustParsePrefix("10.124.1.2/32"),
			serverRoute:        netip.MustParsePrefix("10.124.1.1/32"),
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			clientAddress := testCase.clientAddress
			serverRoute := testCase.serverRoute
			strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
				NameSuffix:   "eap-server",
				TemplateName: "eap-server.conf.tmpl",
				TemplateData: strongSwanTemplateData{
					LocalTrafficSelector: serverRoute.String(),
					AddressPool:          clientAddress.String(),
					EAPUsername:          strongSwanEAPUsername,
					EAPPassword:          strongSwanEAPPassword,
					WithoutEAPIdentity:   testCase.withoutEAPIdentity,
				},
				InnerAddress:        serverRoute.String(),
				PublishDynamicPorts: true,
				PKI:                 &testPKI,
			})
			clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
			t.Cleanup(cancelClient)
			configurations := make(chan ikev2.TunnelConfiguration, 1)
			client, err := ikev2.NewClient(ikev2.ClientOptions{
				Logger:               newTestLogger(t, "client"),
				Context:              clientContext,
				Server:               M.ParseSocksaddrHostPort("127.0.0.1", 0),
				Dialer:               &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress},
				RemoteID:             "server.test",
				CertificateAuthority: testPKI.rootCertificatePEM,
				Authentication: ikev2.ClientAuthenticationOptions{
					Username: strongSwanEAPUsername,
					Password: strongSwanEAPPassword,
				},
				OnTunnelConfiguration: recordTunnelConfigurations(configurations),
			})
			if err != nil {
				t.Fatalf("create EAP IKEv2 client: %v", err)
			}
			t.Cleanup(func() {
				closeErr := client.Close()
				if closeErr != nil {
					t.Errorf("close EAP IKEv2 client: %v", closeErr)
				}
			})
			err = client.Start()
			if err != nil {
				t.Fatalf("start EAP IKEv2 client: %v", err)
			}
			configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
			if !slices.Contains(configuration.Addresses, clientAddress) {
				t.Fatalf("strongSwan did not assign expected EAP client address: %+v", configuration.Addresses)
			}
			if !slices.Contains(configuration.Routes, serverRoute) {
				t.Fatalf("strongSwan did not negotiate expected EAP route: %+v", configuration.Routes)
			}
			strongSwanServer.waitForInstalledChild(t)
			listContext, cancelList := context.WithTimeout(clientContext, 2*time.Second)
			saList, err := runDockerCommand(listContext, "exec", strongSwanServer.name, "swanctl", "--list-sas")
			cancelList()
			if err != nil {
				t.Fatalf("list strongSwan SAs: %v", err)
			}
			if !strings.Contains(saList, "remote '"+strongSwanEAPUsername+"' @") {
				t.Fatalf("strongSwan did not identify the EAP client by its username:\n%s", saList)
			}
			strongSwanServer.waitForDaemonLogEntries(t, "initiating EAP_MSCHAPV2 method")
			daemonLog, err := os.ReadFile(strongSwanServer.daemonLogPath)
			if err != nil {
				t.Fatalf("read strongSwan daemon logs: %v", err)
			}
			if strings.Contains(string(daemonLog), "initiating EAP_IDENTITY method") == testCase.withoutEAPIdentity {
				t.Fatalf("strongSwan EAP-Identity exchange does not match the configuration:\n%s", boundedDiagnosticText(string(daemonLog)))
			}
			exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
			captureStats := strongSwanServer.assertNATTOnly(t)
			strongSwanServer.assertSignatureHashAlgorithms(t, captureStats)
		})
	}
}

func TestClientEAPMSCHAPv2WrongPasswordIsTerminal(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "eap-server-rejection",
		TemplateName: "eap-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: "10.125.0.1/32",
			AddressPool:          "10.125.0.2/32",
			EAPUsername:          strongSwanEAPUsername,
			EAPPassword:          strongSwanEAPPassword,
		},
		InnerAddress:        "10.125.0.1/32",
		PublishDynamicPorts: true,
		PKI:                 &testPKI,
	})
	clientContext, cancelClient := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancelClient)
	observer := &clientPacketObserver{}
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:               newTestLogger(t, "client"),
		Context:              clientContext,
		Server:               M.ParseSocksaddrHostPort("127.0.0.1", 0),
		Dialer:               &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress, observer: observer},
		LocalID:              "client.test",
		RemoteID:             "server.test",
		CertificateAuthority: testPKI.rootCertificatePEM,
		Authentication: ikev2.ClientAuthenticationOptions{
			Username: strongSwanEAPUsername,
			Password: strongSwanEAPWrongPassword,
		},
	})
	if err != nil {
		t.Fatalf("create rejected EAP IKEv2 client: %v", err)
	}
	t.Cleanup(func() {
		closeErr := client.Close()
		if closeErr != nil {
			t.Errorf("close rejected EAP IKEv2 client: %v", closeErr)
		}
	})
	err = client.Start()
	if err != nil {
		t.Fatalf("start rejected EAP IKEv2 client: %v", err)
	}
	waitContext, cancelWait := context.WithTimeout(clientContext, 15*time.Second)
	err = client.WaitReady(waitContext)
	cancelWait()
	if !errors.Is(err, ikev2.ErrClientAuthenticationFailed) {
		t.Fatalf("wrong EAP password was not reported as a terminal authentication failure: %v", err)
	}
	initialRequests := countClientInitialRequests(observer.snapshot())
	time.Sleep(200 * time.Millisecond)
	if countClientInitialRequests(observer.snapshot()) != initialRequests {
		t.Fatal("client retried a permanently rejected authentication")
	}
	if client.Ready() {
		t.Fatal("client became ready after rejected EAP authentication")
	}
	strongSwanServer.assertNoKernelChild(t)
}

func countClientInitialRequests(packets []clientObservedPacket) int {
	var count int
	for _, packet := range packets {
		if packet.outgoing && packet.ikePacket.exchangeType == rekeyExchangeIKESAInit && !packet.ikePacket.response() {
			count++
		}
	}
	return count
}

func TestClientCertificateToStrongSwanServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	for _, testCase := range []struct {
		name          string
		spec          strongSwanTestPKISpec
		clientAddress netip.Prefix
		serverRoute   netip.Prefix
	}{
		{
			name:          "TLSExtKeyUsage",
			clientAddress: netip.MustParsePrefix("10.126.0.2/32"),
			serverRoute:   netip.MustParsePrefix("10.126.0.1/32"),
		},
		{
			name:          "IPsecIKEExtKeyUsage",
			spec:          strongSwanTestPKISpec{ipsecIKEOnlyEKU: true},
			clientAddress: netip.MustParsePrefix("10.126.1.2/32"),
			serverRoute:   netip.MustParsePrefix("10.126.1.1/32"),
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			testPKI := generateStrongSwanTestPKI(t, testCase.spec)
			clientAddress := testCase.clientAddress
			serverRoute := testCase.serverRoute
			strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
				NameSuffix:   "certificate-server",
				TemplateName: "certificate-server.conf.tmpl",
				TemplateData: strongSwanTemplateData{
					LocalTrafficSelector: serverRoute.String(),
					AddressPool:          clientAddress.String(),
				},
				InnerAddress:        serverRoute.String(),
				PublishDynamicPorts: true,
				PKI:                 &testPKI,
			})
			clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
			t.Cleanup(cancelClient)
			configurations := make(chan ikev2.TunnelConfiguration, 1)
			clientCertificateChain := append(append([]byte(nil), testPKI.clientCertificatePEM...), testPKI.intermediateCertificatePEM...)
			client, err := ikev2.NewClient(ikev2.ClientOptions{
				Logger:               newTestLogger(t, "client"),
				Context:              clientContext,
				Server:               M.ParseSocksaddrHostPort("127.0.0.1", 0),
				Dialer:               &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress},
				LocalID:              "client.test",
				RemoteID:             "server.test",
				CertificateAuthority: testPKI.rootCertificatePEM,
				Authentication: ikev2.ClientAuthenticationOptions{
					Certificate: clientCertificateChain,
					Key:         testPKI.clientPrivateKeyPEM,
				},
				OnTunnelConfiguration: recordTunnelConfigurations(configurations),
			})
			if err != nil {
				t.Fatalf("create certificate IKEv2 client: %v", err)
			}
			t.Cleanup(func() {
				closeErr := client.Close()
				if closeErr != nil {
					t.Errorf("close certificate IKEv2 client: %v", closeErr)
				}
			})
			err = client.Start()
			if err != nil {
				t.Fatalf("start certificate IKEv2 client: %v", err)
			}
			configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
			if !slices.Contains(configuration.Addresses, clientAddress) {
				t.Fatalf("strongSwan did not assign expected certificate client address: %+v", configuration.Addresses)
			}
			if !slices.Contains(configuration.Routes, serverRoute) {
				t.Fatalf("strongSwan did not negotiate expected certificate route: %+v", configuration.Routes)
			}
			strongSwanServer.waitForInstalledChild(t)
			exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
			captureStats := strongSwanServer.assertNATTOnly(t)
			strongSwanServer.assertSignatureHashAlgorithms(t, captureStats)
		})
	}
}

func TestClientVerifiesServerCertificateAgainstConfiguredServer(t *testing.T) {
	t.Parallel()
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientPool := netip.MustParsePrefix("10.160.0.0/24")
	serverRoute := netip.MustParsePrefix("10.160.1.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "configured-server",
		TemplateName: "eap-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverRoute.String(),
			AddressPool:          clientPool.String(),
			EAPUsername:          strongSwanEAPUsername,
			EAPPassword:          strongSwanEAPPassword,
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
		PKI:                 &testPKI,
	})
	startClient := func(serverName string) (*ikev2.Client, context.Context, chan ikev2.TunnelConfiguration) {
		clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
		t.Cleanup(cancelClient)
		configurations := make(chan ikev2.TunnelConfiguration, 1)
		client, err := ikev2.NewClient(ikev2.ClientOptions{
			Logger:               newTestLogger(t, "client"),
			Context:              clientContext,
			Server:               M.ParseSocksaddrHostPort(serverName, 0),
			LocalID:              "client.test",
			CertificateAuthority: testPKI.rootCertificatePEM,
			Authentication: ikev2.ClientAuthenticationOptions{
				Username: strongSwanEAPUsername,
				Password: strongSwanEAPPassword,
			},
			Dialer: &clientLifecycleDialer{
				Dialer:      N.SystemDialer,
				ikeAddress:  strongSwanServer.ikeAddress,
				nattAddress: strongSwanServer.nattAddress,
				wrapPacketConn: func(conn net.PacketConn) net.PacketConn {
					return bufio.NewUnidirectionalNATPacketConn(
						bufio.NewPacketConn(conn),
						M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 0),
						M.Socksaddr{Fqdn: serverName},
					)
				},
			},
			OnTunnelConfiguration: recordTunnelConfigurations(configurations),
		})
		if err != nil {
			t.Fatalf("create IKEv2 client for %s: %v", serverName, err)
		}
		t.Cleanup(func() {
			closeErr := client.Close()
			if closeErr != nil {
				t.Errorf("close IKEv2 client for %s: %v", serverName, closeErr)
			}
		})
		err = client.Start()
		if err != nil {
			t.Fatalf("start IKEv2 client for %s: %v", serverName, err)
		}
		return client, clientContext, configurations
	}

	client, clientContext, configurations := startClient("server.test")
	configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	strongSwanServer.waitForInstalledChild(t)
	exchangeClientEcho(t, client, clientContext, configuration.Addresses[0].Addr(), serverRoute.Addr(), 1)

	client, clientContext, _ = startClient("other.test")
	waitContext, cancelWait := context.WithTimeout(clientContext, 15*time.Second)
	err := client.WaitReady(waitContext)
	cancelWait()
	if !errors.Is(err, ikev2.ErrClientAuthenticationFailed) {
		t.Fatalf("a server certificate for another name did not fail authentication: %v", err)
	}
	var hostnameError x509.HostnameError
	if !errors.As(err, &hostnameError) || hostnameError.Host != "other.test" {
		t.Fatalf("authentication did not fail on the configured server name: %v", err)
	}
	if client.Ready() {
		t.Fatal("client became ready with a server certificate for another name")
	}
}

func TestClientRequestsServerCertificateWithRootCAs(t *testing.T) {
	t.Parallel()
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParsePrefix("10.161.0.2/32")
	serverRoute := netip.MustParsePrefix("10.161.0.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "root-cas",
		TemplateName: "eap-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverRoute.String(),
			AddressPool:          clientAddress.String(),
			EAPUsername:          strongSwanEAPUsername,
			EAPPassword:          strongSwanEAPPassword,
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
		PKI:                 &testPKI,
	})
	rootCAs := x509.NewCertPool()
	if !rootCAs.AppendCertsFromPEM(testPKI.rootCertificatePEM) {
		t.Fatal("load test root CA into a certificate pool")
	}
	clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  clientContext,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		LocalID:  "client.test",
		RemoteID: "server.test",
		RootCAs:  rootCAs,
		Authentication: ikev2.ClientAuthenticationOptions{
			Username: strongSwanEAPUsername,
			Password: strongSwanEAPPassword,
		},
		Dialer: &clientLifecycleDialer{
			Dialer:      N.SystemDialer,
			ikeAddress:  strongSwanServer.ikeAddress,
			nattAddress: strongSwanServer.nattAddress,
		},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create IKEv2 client trusting root CAs: %v", err)
	}
	t.Cleanup(func() {
		closeErr := client.Close()
		if closeErr != nil {
			t.Errorf("close IKEv2 client trusting root CAs: %v", closeErr)
		}
	})
	err = client.Start()
	if err != nil {
		t.Fatalf("start IKEv2 client trusting root CAs: %v", err)
	}
	waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	strongSwanServer.waitForInstalledChild(t)
	exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
}

type switchableServerDialer struct {
	badIKE   M.Socksaddr
	badNATT  M.Socksaddr
	goodIKE  M.Socksaddr
	goodNATT M.Socksaddr
	useGood  atomic.Bool
	dials    atomic.Int32
}

func (d *switchableServerDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	target := d.badIKE
	if d.useGood.Load() {
		target = d.goodIKE
		if destination.Port == 4500 {
			target = d.goodNATT
		}
	} else if destination.Port == 4500 {
		target = d.badNATT
	}
	return N.SystemDialer.DialContext(ctx, network, target)
}

func (d *switchableServerDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

func TestClientAuthenticationFailureTerminalAndWakeup(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)

	badLoopback := listenLoopbackServer(t, false)
	badServer, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "bad-server"),
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte("different-psk")},
		AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.173.0.2/32")},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create bad server: %v", err)
	}
	t.Cleanup(func() { _ = badServer.Close() })
	err = badServer.Start(badLoopback.transport)
	if err != nil {
		t.Fatalf("start bad server: %v", err)
	}

	clientAddress := netip.MustParseAddr("10.173.1.2")
	serverAddress := netip.MustParseAddr("10.173.1.1")
	goodLoopback := listenLoopbackServer(t, false)
	goodServer, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          ctx,
		Logger:           newTestLogger(t, "good-server"),
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte("client-psk")},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create good server: %v", err)
	}
	t.Cleanup(func() { _ = goodServer.Close() })
	err = goodServer.Start(goodLoopback.transport)
	if err != nil {
		t.Fatalf("start good server: %v", err)
	}

	dialer := &switchableServerDialer{
		badIKE:   badLoopback.address,
		badNATT:  M.SocksaddrFrom(badLoopback.address.Addr, badLoopback.natTraversalPort),
		goodIKE:  goodLoopback.address,
		goodNATT: M.SocksaddrFrom(goodLoopback.address.Addr, goodLoopback.natTraversalPort),
	}
	configurations := make(chan ikev2.TunnelConfiguration, 2)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:               ctx,
		Logger:                newTestLogger(t, "client"),
		Server:                M.ParseSocksaddrHostPort("127.0.0.1", 500),
		NATTraversalPort:      4500,
		RemoteID:              "server.test",
		Authentication:        ikev2.ClientAuthenticationOptions{PresharedKey: []byte("client-psk")},
		Dialer:                dialer,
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
	started := time.Now()
	err = client.WaitReady(ctx)
	if !errors.Is(err, ikev2.ErrClientAuthenticationFailed) {
		t.Fatalf("expected ErrClientAuthenticationFailed from WaitReady, got: %v", err)
	}
	if time.Since(started) > 5*time.Second {
		t.Fatalf("WaitReady did not return terminal error promptly: %s", time.Since(started))
	}
	readContext, cancelRead := context.WithTimeout(ctx, 200*time.Millisecond)
	_, err = client.ReadDataPackets(readContext)
	cancelRead()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected ReadDataPackets to keep blocking across the terminal error, got: %v", err)
	}
	status := client.Status()
	if !errors.Is(status.TerminalError, ikev2.ErrClientAuthenticationFailed) || status.Ready {
		t.Fatalf("expected status to carry the terminal authentication failure, got %+v", status)
	}

	dialer.useGood.Store(true)
	dialsBeforeResume := dialer.dials.Load()
	client.Suspend()
	client.Resume()
	client.Resume()
	time.Sleep(500 * time.Millisecond)
	if dials := dialer.dials.Load(); dials != dialsBeforeResume {
		t.Fatalf("Resume retried a terminal authentication failure: %d new dials", dials-dialsBeforeResume)
	}
	waitContext, cancelWait := context.WithTimeout(ctx, time.Second)
	err = client.WaitReady(waitContext)
	cancelWait()
	if !errors.Is(err, ikev2.ErrClientAuthenticationFailed) {
		t.Fatalf("expected the terminal error to survive Suspend and Resume, got: %v", err)
	}
	if !errors.Is(client.Status().TerminalError, ikev2.ErrClientAuthenticationFailed) {
		t.Fatalf("Suspend and Resume cleared the terminal error: %+v", client.Status())
	}

	client.RestartSession()
	waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	if terminalError := client.Status().TerminalError; terminalError != nil {
		t.Fatalf("RestartSession did not clear the terminal error: %v", terminalError)
	}
	exchangeTunnelEcho(t, client, goodServer, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 32))

	dialer.useGood.Store(false)
	client.RestartSession()
	err = client.WaitReady(ctx)
	if !errors.Is(err, ikev2.ErrClientAuthenticationFailed) {
		t.Fatalf("expected terminal error again after RestartSession against bad server, got: %v", err)
	}
	dialer.useGood.Store(true)
	client.RestartSession()
	waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
	exchangeTunnelEcho(t, client, goodServer, ctx, ctx, clientAddress, serverAddress, 2, make([]byte, 32))
}
