package test

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestStrongSwanEAPTLSClientToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParseAddr("10.146.0.2")
	serverAddress := netip.MustParseAddr("10.146.0.1")
	strongSwanClient := exerciseStrongSwanAuthenticatedTunnel(t,
		ikev2.ServerOptions{
			Certificate: testPKI.serverCertificateChainPEM,
			Key:         testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{
				EAPTLS: &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
			},
		},
		strongSwanContainerOptions{
			NameSuffix:   "eap-tls-client",
			TemplateName: "eap-tls-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
			},
			TLSVersionMax: "1.3",
			PKI:           &testPKI,
		},
		clientAddress,
		serverAddress,
	)
	strongSwanClient.assertNegotiatedTLSVersion(t, "1.3")
}

func TestClientEAPTLSToStrongSwanServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParsePrefix("10.148.0.2/32")
	serverRoute := netip.MustParsePrefix("10.148.0.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "eap-tls-server",
		TemplateName: "eap-tls-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverRoute.String(),
			AddressPool:          clientAddress.String(),
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
		TLSVersionMax:       "1.3",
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
		RemoteID:             "@server.test",
		CertificateAuthority: testPKI.rootCertificatePEM,
		Authentication: ikev2.ClientAuthenticationOptions{
			EAPTLS: &ikev2.ClientEAPTLSOptions{
				Identity:    "client.test",
				Certificate: clientCertificateChain,
				Key:         testPKI.clientPrivateKeyPEM,
			},
		},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create EAP-TLS IKEv2 client: %v", err)
	}
	t.Cleanup(func() {
		closeErr := client.Close()
		if closeErr != nil {
			t.Errorf("close EAP-TLS IKEv2 client: %v", closeErr)
		}
	})
	err = client.Start()
	if err != nil {
		t.Fatalf("start EAP-TLS IKEv2 client: %v", err)
	}
	configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	if !slices.Contains(configuration.Addresses, clientAddress) {
		t.Fatalf("strongSwan did not assign expected EAP-TLS client address: %+v", configuration.Addresses)
	}
	if !slices.Contains(configuration.Routes, serverRoute) {
		t.Fatalf("strongSwan did not negotiate expected EAP-TLS route: %+v", configuration.Routes)
	}
	strongSwanServer.waitForInstalledChild(t)
	exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
	strongSwanServer.assertNegotiatedTLSVersion(t, "1.3")
	captureStats := strongSwanServer.assertNATTOnly(t)
	strongSwanServer.assertSignatureHashAlgorithms(t, captureStats)
}

func TestStrongSwanEAPTLSWithoutExtendedMasterSecretRejected(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:     serverContext,
		LocalID:     "server.test",
		Certificate: testPKI.serverCertificateChainPEM,
		Key:         testPKI.serverPrivateKeyPEM,
		Authentication: ikev2.ServerAuthenticationOptions{
			EAPTLS: &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.147.0.2/32")},
		Routes:           []netip.Prefix{netip.MustParsePrefix("10.147.0.1/32")},
		Logger:           newTestLogger(t, "server"),
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create EAP-TLS IKEv2 server: %v", err)
	}
	t.Cleanup(func() {
		closeErr := server.Close()
		if closeErr != nil {
			t.Errorf("close EAP-TLS IKEv2 server: %v", closeErr)
		}
	})
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start EAP-TLS IKEv2 server: %v", err)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "eap-tls-legacy-client",
		TemplateName: "eap-tls-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: "10.147.0.1/32",
		},
		PKI: &testPKI,
	})
	failureOutput := strongSwanClient.initiateExpectFailure(t)
	if !strings.Contains(failureOutput, "received EAP_FAILURE") {
		t.Fatalf("strongSwan did not observe a terminal EAP failure:\n%s", failureOutput)
	}
	strongSwanClient.assertNegotiatedTLSVersion(t, "1.2")
	strongSwanClient.assertNoKernelChild(t)
	capturePath := strongSwanClient.stopCapture(t)
	captureStats, err := readOuterCapture(capturePath)
	if err != nil {
		t.Fatalf("read rejected EAP-TLS packet capture: %v", err)
	}
	if captureStats.esp4500Packets != 0 || captureStats.rawESPPackets != 0 {
		t.Fatalf("rejected EAP-TLS authentication emitted ESP traffic: %+v", captureStats)
	}
}
