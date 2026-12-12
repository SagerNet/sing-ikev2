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

func TestStrongSwanEd25519CertificateClientToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{
		authority: strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeEd25519},
		server:    strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeEd25519},
		client:    strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeEd25519},
	})
	clientAddress := netip.MustParseAddr("10.149.0.2")
	serverAddress := netip.MustParseAddr("10.149.0.1")
	strongSwanClient := exerciseStrongSwanAuthenticatedTunnel(t,
		ikev2.ServerOptions{
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		strongSwanContainerOptions{
			NameSuffix:   "ed25519-certificate-client",
			TemplateName: "certificate-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
			},
			PKI: &testPKI,
		},
		clientAddress,
		serverAddress,
	)
	strongSwanClient.waitForDaemonLogEntries(t,
		"authentication of 'client.test' (myself) with ED25519 successful",
		"authentication of 'server.test' with ED25519 successful",
		"sending issuer cert \"CN=sing-ikev2 test intermediate CA\"",
		"received issuer cert \"CN=sing-ikev2 test intermediate CA\"",
	)
}

func TestClientEd25519CertificateToStrongSwanServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{
		authority: strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeEd25519},
		server:    strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeEd25519},
		client:    strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeEd25519},
	})
	clientAddress := netip.MustParsePrefix("10.150.0.2/32")
	serverRoute := netip.MustParsePrefix("10.150.0.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "ed25519-certificate-server",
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
		t.Fatalf("create Ed25519 certificate IKEv2 client: %v", err)
	}
	t.Cleanup(func() {
		closeErr := client.Close()
		if closeErr != nil {
			t.Errorf("close Ed25519 certificate IKEv2 client: %v", closeErr)
		}
	})
	err = client.Start()
	if err != nil {
		t.Fatalf("start Ed25519 certificate IKEv2 client: %v", err)
	}
	configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	if !slices.Contains(configuration.Addresses, clientAddress) {
		t.Fatalf("strongSwan did not assign expected Ed25519 client address: %+v", configuration.Addresses)
	}
	if !slices.Contains(configuration.Routes, serverRoute) {
		t.Fatalf("strongSwan did not negotiate expected Ed25519 route: %+v", configuration.Routes)
	}
	strongSwanServer.waitForInstalledChild(t)
	exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
	strongSwanServer.waitForDaemonLogEntries(t,
		"authentication of 'server.test' (myself) with ED25519 successful",
		"authentication of 'client.test' with ED25519 successful",
		"received issuer cert \"CN=sing-ikev2 test intermediate CA\"",
	)
	captureStats := strongSwanServer.assertNATTOnly(t)
	strongSwanServer.assertSignatureHashAlgorithms(t, captureStats)
}
