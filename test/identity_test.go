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

func TestDistinguishedNameIdentity(t *testing.T) {
	t.Parallel()
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientChain := certificateChainPEM(testPKI.clientCertificatePEM, testPKI.intermediateCertificatePEM)
	for index, testCase := range []struct {
		name     string
		remoteID string
		success  bool
	}{
		{name: "Matching", remoteID: "dn:CN=server.test", success: true},
		{name: "CaseInsensitiveValue", remoteID: "dn:CN=SERVER.test", success: true},
		{name: "Mismatch", remoteID: "dn:CN=other.test"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.AddrFrom4([4]byte{10, 204, byte(index), 2})
			serverAddress := netip.AddrFrom4([4]byte{10, 204, byte(index), 1})
			loopback := listenLoopbackServer(t, false)
			server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
				options: ikev2.ServerOptions{
					LocalID:        "dn:CN=server.test",
					Certificate:    testPKI.serverCertificateChainPEM,
					Key:            testPKI.serverPrivateKeyPEM,
					Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
				},
				clientAddress: clientAddress,
				serverAddress: serverAddress,
			}, loopback.transport)
			client, events := newLoopbackTestClient(t, ctx, loopback, ikev2.ClientOptions{
				LocalID:              "dn:CN=client.test",
				RemoteID:             testCase.remoteID,
				CertificateAuthority: testPKI.rootCertificatePEM,
				Authentication: ikev2.ClientAuthenticationOptions{
					Certificate: clientChain,
					Key:         testPKI.clientPrivateKeyPEM,
				},
			})
			if !testCase.success {
				waitClientFailure(t, client, 15*time.Second)
				return
			}
			waitForSessionConfiguration(t, client, events, 15*time.Second)
			exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
		})
	}
}

func TestDistinguishedNameMustMatchCertificate(t *testing.T) {
	t.Parallel()
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	loopback := listenLoopbackServer(t, false)
	startLoopbackTestServer(t, ctx, loopbackServerSetup{
		options: ikev2.ServerOptions{
			LocalID:        "server.test",
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		clientAddress: netip.MustParseAddr("10.205.0.2"),
		serverAddress: netip.MustParseAddr("10.205.0.1"),
	}, loopback.transport)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Context:              ctx,
		Logger:               newTestLogger(t, "client"),
		Server:               loopback.address,
		NATTraversalPort:     loopback.natTraversalPort,
		LocalID:              "dn:CN=someone-else.test",
		RemoteID:             "server.test",
		CertificateAuthority: testPKI.rootCertificatePEM,
		Authentication: ikev2.ClientAuthenticationOptions{
			Certificate: certificateChainPEM(testPKI.clientCertificatePEM, testPKI.intermediateCertificatePEM),
			Key:         testPKI.clientPrivateKeyPEM,
		},
	})
	if err != nil {
		return
	}
	t.Cleanup(func() { _ = client.Close() })
	err = client.Start()
	if err != nil {
		return
	}
	waitClientFailure(t, client, 15*time.Second)
}

func TestNullIdentity(t *testing.T) {
	t.Parallel()
	for index, testCase := range []struct {
		name           string
		clientLocalID  string
		clientRemoteID string
		serverLocalID  string
	}{
		{name: "Initiator", clientLocalID: "%null", clientRemoteID: "server.test", serverLocalID: "server.test"},
		{name: "Responder", clientLocalID: "client.test", clientRemoteID: "%null", serverLocalID: "%null"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.AddrFrom4([4]byte{10, 206, byte(index), 2})
			serverAddress := netip.AddrFrom4([4]byte{10, 206, byte(index), 1})
			loopback := listenLoopbackServer(t, false)
			server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
				options: ikev2.ServerOptions{
					LocalID:        testCase.serverLocalID,
					Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
				},
				clientAddress: clientAddress,
				serverAddress: serverAddress,
			}, loopback.transport)
			client, events := newLoopbackTestClient(t, ctx, loopback, ikev2.ClientOptions{
				LocalID:        testCase.clientLocalID,
				RemoteID:       testCase.clientRemoteID,
				Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
			})
			waitForSessionConfiguration(t, client, events, 15*time.Second)
			exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
		})
	}
}

func TestNullIdentityCannotNameCertificate(t *testing.T) {
	t.Parallel()
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          context.Background(),
		Logger:           newTestLogger(t, "server"),
		LocalID:          "%null",
		Certificate:      testPKI.serverCertificateChainPEM,
		Key:              testPKI.serverPrivateKeyPEM,
		Authentication:   ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: "user", Password: "password"}}},
		AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.207.0.2/32")},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		return
	}
	t.Cleanup(func() { _ = server.Close() })
	loopback := listenLoopbackServer(t, false)
	err = server.Start(loopback.transport)
	if err == nil {
		t.Fatal("a certificate server must not accept %null as its certificate identity")
	}
}

func TestStrongSwanDistinguishedNameClientToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParseAddr("10.208.0.2")
	serverAddress := netip.MustParseAddr("10.208.0.1")
	strongSwanClient := exerciseStrongSwanAuthenticatedTunnel(t,
		ikev2.ServerOptions{
			LocalID:        "dn:CN=server.test",
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		strongSwanContainerOptions{
			NameSuffix:   "dn-client",
			TemplateName: "certificate-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
				ClientID:              "CN=client.test",
				ServerID:              "CN=server.test",
			},
			PKI: &testPKI,
		},
		clientAddress,
		serverAddress,
	)
	strongSwanClient.waitForDaemonLogEntries(t,
		"authentication of 'CN=client.test' (myself)",
		"authentication of 'CN=server.test' with",
	)
}

func TestClientDistinguishedNameToStrongSwanServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParsePrefix("10.208.1.2/32")
	serverRoute := netip.MustParsePrefix("10.208.1.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "dn-server",
		TemplateName: "certificate-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverRoute.String(),
			AddressPool:          clientAddress.String(),
			ClientID:             "CN=client.test",
			ServerID:             "CN=server.test",
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
		PKI:                 &testPKI,
	})
	client, configuration, clientContext := startClientToStrongSwanCertificateServer(t, strongSwanServer, &testPKI, ikev2.ClientOptions{
		LocalID:  "dn:CN=client.test",
		RemoteID: "dn:CN=server.test",
	})
	if !slices.Contains(configuration.Addresses, clientAddress) {
		t.Fatalf("strongSwan did not assign the expected address: %+v", configuration.Addresses)
	}
	strongSwanServer.waitForInstalledChild(t)
	exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
	strongSwanServer.waitForDaemonLogEntries(t,
		"authentication of 'CN=client.test' with",
		"authentication of 'CN=server.test' (myself)",
	)
}

func startClientToStrongSwanCertificateServer(
	t *testing.T,
	strongSwanServer *strongSwanContainer,
	testPKI *strongSwanTestPKI,
	options ikev2.ClientOptions,
) (*ikev2.Client, ikev2.TunnelConfiguration, context.Context) {
	t.Helper()
	clientContext, cancelClient := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelClient)
	events := make(chan ikev2.TunnelConfigurationEvent, 4)
	options.Context = clientContext
	options.Logger = newTestLogger(t, "client")
	options.Server = M.ParseSocksaddrHostPort("127.0.0.1", 0)
	options.Dialer = &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress}
	if options.LocalID == "" {
		options.LocalID = "client.test"
	}
	if options.RemoteID == "" {
		options.RemoteID = "server.test"
	}
	if len(options.CertificateAuthority) == 0 && options.RootCAs == nil {
		options.CertificateAuthority = testPKI.rootCertificatePEM
	}
	if len(options.Authentication.Certificate) == 0 {
		options.Authentication.Certificate = certificateChainPEM(testPKI.clientCertificatePEM, testPKI.intermediateCertificatePEM)
		options.Authentication.Key = testPKI.clientPrivateKeyPEM
	}
	options.OnTunnelConfiguration = recordTunnelConfigurationEvents(events)
	client, err := ikev2.NewClient(options)
	if err != nil {
		t.Fatalf("create certificate client: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	err = client.Start()
	if err != nil {
		t.Fatalf("start certificate client: %v", err)
	}
	configuration := waitForSessionConfiguration(t, client, events, 30*time.Second)
	return client, configuration, clientContext
}
