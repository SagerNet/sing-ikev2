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

func TestStrongSwanRekeyWithRequiredAdditionalKeyExchange(t *testing.T) {
	t.Parallel()
	requireStrongSwanPostQuantumInterop(t)
	clientAddress := netip.MustParseAddr("10.146.0.2")
	serverAddress := netip.MustParseAddr("10.146.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 150*time.Second)
	t.Cleanup(cancelServer)
	server := startPostQuantumFollowupServer(t, serverContext, clientAddress, serverAddress, ikev2.TimingOptions{})
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "followup-rekey-client",
		TemplateName: "postquantum-rekey-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          postQuantumPSK,
			KeyExchange:           "ke1_mlkem768",
			ESPProposal:           "aes128gcm16-curve25519-ke1_mlkem768",
		},
		PostQuantum:  true,
		UserspaceESP: true,
	})
	strongSwanClient.initiate(t)
	strongSwanClient.waitForNegotiatedAlgorithms(t, "ML_KEM_768")
	initial := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(rekeySASnapshot) bool { return true })
	exchangePostQuantumEcho(t, server, serverContext, strongSwanClient, clientAddress, serverAddress)

	ikeRekey := startStrongSwanRekey(t, strongSwanClient, "--ike", strongSwanConnection+"-client")
	ikeRekey.wait(t)
	rekeyedIKE := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike != initial.snapshot.ike && snapshot.child == initial.snapshot.child
	})
	exchangePostQuantumEcho(t, server, serverContext, strongSwanClient, clientAddress, serverAddress)

	childRekey := startStrongSwanRekey(t, strongSwanClient, "--child", strongSwanConnection)
	childRekey.wait(t)
	waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == rekeyedIKE.snapshot.ike && snapshot.child != rekeyedIKE.snapshot.child
	})
	exchangePostQuantumEcho(t, server, serverContext, strongSwanClient, clientAddress, serverAddress)

	capturePath := strongSwanClient.stopCapture(t)
	captureStats, captureError := readPostQuantumCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read post-quantum rekey packet capture: %v", captureError)
	}
	assertPostQuantumFollowupExchanges(t, captureStats, 2)
}

func TestGoInitiatedRekeyWithRequiredAdditionalKeyExchange(t *testing.T) {
	t.Parallel()
	requireStrongSwanPostQuantumInterop(t)
	clientAddress := netip.MustParseAddr("10.147.0.2")
	serverAddress := netip.MustParseAddr("10.147.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 180*time.Second)
	t.Cleanup(cancelServer)
	server := startPostQuantumFollowupServer(t, serverContext, clientAddress, serverAddress, ikev2.TimingOptions{
		IKESALifetime: ikev2.LifetimeOptions{
			Soft: 5 * time.Second,
			Hard: 150 * time.Second,
		},
		ChildSALifetime: ikev2.LifetimeOptions{
			Soft: 8 * time.Second,
			Hard: 150 * time.Second,
		},
	})
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "followup-lifetime-client",
		TemplateName: "postquantum-rekey-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          postQuantumPSK,
			KeyExchange:           "ke1_mlkem768",
			ESPProposal:           "aes128gcm16-curve25519-ke1_mlkem768",
		},
		PostQuantum:  true,
		UserspaceESP: true,
	})
	strongSwanClient.initiate(t)
	strongSwanClient.waitForNegotiatedAlgorithms(t, "ML_KEM_768")
	initial := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(rekeySASnapshot) bool { return true })
	exchangePostQuantumEcho(t, server, serverContext, strongSwanClient, clientAddress, serverAddress)

	childRekey := startStrongSwanRekey(t, strongSwanClient, "--child", strongSwanConnection)
	childRekey.wait(t)
	pfsChild := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.child != initial.snapshot.child
	})
	exchangePostQuantumEcho(t, server, serverContext, strongSwanClient, clientAddress, serverAddress)

	rekeyedIKE := waitForPostQuantumFollowupSnapshot(t, strongSwanClient, 20*time.Second, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike != pfsChild.snapshot.ike
	})
	exchangePostQuantumEcho(t, server, serverContext, strongSwanClient, clientAddress, serverAddress)

	waitForPostQuantumFollowupSnapshot(t, strongSwanClient, 20*time.Second, func(snapshot rekeySASnapshot) bool {
		return snapshot.child != rekeyedIKE.child
	})
	exchangePostQuantumEcho(t, server, serverContext, strongSwanClient, clientAddress, serverAddress)

	capturePath := strongSwanClient.stopCapture(t)
	captureStats, captureError := readPostQuantumCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read post-quantum lifetime rekey packet capture: %v", captureError)
	}
	assertPostQuantumFollowupExchanges(t, captureStats, 3)
}

func TestClientChildRekeyWithRequiredAdditionalKeyExchange(t *testing.T) {
	t.Parallel()
	requireStrongSwanPostQuantumInterop(t)
	clientAddress := netip.MustParsePrefix("10.148.0.2/32")
	serverRoute := netip.MustParsePrefix("10.148.0.1/32")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "followup-client-rekey-server",
		TemplateName: "postquantum-rekey-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverRoute.String(),
			AddressPool:          clientAddress.String(),
			PresharedKey:         postQuantumPSK,
			KeyExchange:          "ke1_mlkem768",
			ESPProposal:          "aes128gcm16-curve25519-ke1_mlkem768",
		},
		InnerAddress:        serverRoute.String(),
		PublishDynamicPorts: true,
		PostQuantum:         true,
		UserspaceESP:        true,
	})
	clientContext, cancelClient := context.WithTimeout(context.Background(), 150*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 4)
	client, clientError := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  clientContext,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		Dialer:   &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress},
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(postQuantumPSK),
		},
		PostQuantum:           ikev2.PostQuantumKeyExchangeRequired,
		ESPProposals:          []string{"aes128gcm16-curve25519-ke1_mlkem768"},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if clientError != nil {
		t.Fatalf("create IKEv2 client: %v", clientError)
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
	waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	strongSwanServer.waitForInstalledChild(t)
	strongSwanServer.waitForNegotiatedAlgorithms(t, "ML_KEM_768")
	exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
	initial := waitForSingleRekeySASnapshotEvidence(t, strongSwanServer, func(rekeySASnapshot) bool { return true })

	childRekey := startStrongSwanRekey(t, strongSwanServer, "--child", strongSwanConnection)
	childRekey.wait(t)
	waitForSingleRekeySASnapshotEvidence(t, strongSwanServer, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == initial.snapshot.ike && snapshot.child != initial.snapshot.child
	})
	for sequence := 2; sequence <= 4; sequence++ {
		exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), sequence)
	}
	select {
	case configuration := <-configurations:
		t.Fatalf("client reestablished instead of rekeying in place: %+v", configuration)
	default:
	}

	capturePath := strongSwanServer.stopCapture(t)
	captureStats, captureError := readPostQuantumCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read post-quantum client rekey packet capture: %v", captureError)
	}
	assertPostQuantumFollowupExchanges(t, captureStats, 1)
}

func startPostQuantumFollowupServer(
	t *testing.T,
	serverContext context.Context,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	options ikev2.TimingOptions,
) *ikev2.Server {
	t.Helper()
	transport := listenServerTransport(t)
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Context:          serverContext,
		Timing:           options,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(postQuantumPSK)},
		PostQuantum:      ikev2.PostQuantumKeyExchangeRequired,
		ESPProposals:     []string{"aes128gcm16-curve25519-ke1_mlkem768"},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Logger:           newTestLogger(t, "server"),
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create IKEv2 server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close IKEv2 server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start IKEv2 server: %v", startError)
	}
	return server
}

func waitForPostQuantumFollowupSnapshot(
	t *testing.T,
	container *strongSwanContainer,
	timeout time.Duration,
	accept func(rekeySASnapshot) bool,
) rekeySASnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		snapshot, readError := readLifetimeSASnapshot(container)
		if readError == nil && accept(snapshot.snapshot) {
			return snapshot.snapshot
		}
		if !time.Now().Before(deadline) {
			t.Fatalf("wait for the expected strongSwan SA snapshot: %v", readError)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func assertPostQuantumFollowupExchanges(t *testing.T, stats postQuantumCaptureStats, expected int) {
	t.Helper()
	if stats.followupRequests < expected || stats.followupResponses < expected {
		t.Fatalf("packet capture observed %d/%d IKE_FOLLOWUP_KE requests/responses, expected at least %d: %+v",
			stats.followupRequests, stats.followupResponses, expected, stats)
	}
}
