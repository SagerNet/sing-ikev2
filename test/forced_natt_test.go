package test

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
)

func TestForcedNATTraversalWithoutNAT(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.200.0.2")
	serverAddress := netip.MustParseAddr("10.200.0.1")
	loopback := listenRecordingLoopbackServer(t, false)
	server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
		options: ikev2.ServerOptions{
			LocalID:        "server.test",
			Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		},
		clientAddress: clientAddress,
		serverAddress: serverAddress,
	}, loopback.transport)
	client, events := newLoopbackTestClient(t, ctx, loopback.loopbackServer, ikev2.ClientOptions{
		LocalID:        "client.test",
		RemoteID:       "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
	})
	event := waitForTunnelConfigurationEvent(t, client, events, 10*time.Second)
	if event.Reason != ikev2.TunnelConfigurationEventInitial {
		t.Fatalf("expected an initial configuration event, got %s", event.Reason)
	}
	for sequence := uint16(1); sequence <= 3; sequence++ {
		exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, sequence, make([]byte, 64))
	}

	ikeTraffic := classifyRecordedDatagrams(t, loopback.ike.snapshot(), false)
	if ikeTraffic.unparsedIKEData != 0 {
		t.Fatalf("IKE port carried %d datagrams that are not IKE messages", ikeTraffic.unparsedIKEData)
	}
	for _, message := range ikeTraffic.ike {
		if message.packet.exchangeType != fragmentationExchangeIKESAInit {
			t.Fatalf("IKE port carried exchange %d; only IKE_SA_INIT may use UDP 500", message.packet.exchangeType)
		}
	}
	request, response := findIKESAInitExchange(t, ikeTraffic.ike)
	clientIKEAddress := request.datagram.peer
	serverIKEAddress := loopback.ike.localAddrPort()
	requestHashes, err := extractNATDetectionHashes(request.packet)
	if err != nil {
		t.Fatalf("parse client NAT detection: %v", err)
	}
	if bytes.Equal(requestHashes.source, natDetectionHash(request.packet.initiatorSPI, 0, clientIKEAddress)) {
		t.Fatal("client sent the real NAT_DETECTION_SOURCE_IP hash; forced NAT-T requires a perturbed hash")
	}
	if !bytes.Equal(requestHashes.destination, natDetectionHash(request.packet.initiatorSPI, 0, serverIKEAddress)) {
		t.Fatal("client NAT_DETECTION_DESTINATION_IP does not match the real server address")
	}
	responseHashes, err := extractNATDetectionHashes(response.packet)
	if err != nil {
		t.Fatalf("parse server NAT detection: %v", err)
	}
	initiatorSPI, responderSPI := response.packet.initiatorSPI, response.packet.responderSPI
	if bytes.Equal(responseHashes.source, natDetectionHash(initiatorSPI, responderSPI, serverIKEAddress)) {
		t.Fatal("server sent the real NAT_DETECTION_SOURCE_IP hash; forced NAT-T requires a perturbed hash")
	}
	if !bytes.Equal(responseHashes.destination, natDetectionHash(initiatorSPI, responderSPI, clientIKEAddress)) {
		t.Fatal("server NAT_DETECTION_DESTINATION_IP does not match the real client address")
	}

	natTraversalTraffic := classifyRecordedDatagrams(t, loopback.natTraversal.snapshot(), true)
	if natTraversalTraffic.unparsedIKEData != 0 {
		t.Fatalf("NAT-T port carried %d malformed IKE messages", natTraversalTraffic.unparsedIKEData)
	}
	var authentication bool
	for _, message := range natTraversalTraffic.ike {
		if message.packet.exchangeType == fragmentationExchangeIKESAInit {
			t.Fatal("IKE_SA_INIT unexpectedly used the NAT-T port in the default UDP transport")
		}
		if message.packet.exchangeType == fragmentationExchangeIKEAuth {
			authentication = true
		}
	}
	if !authentication {
		t.Fatal("IKE_AUTH did not float to the NAT-T port")
	}
	if natTraversalTraffic.inboundESP == 0 || natTraversalTraffic.outboundESP == 0 {
		t.Fatalf("ESP did not use UDP encapsulation in both directions: %+v", natTraversalTraffic)
	}

	status := client.Status()
	if !status.Ready || status.Suspended || status.TerminalError != nil {
		t.Fatalf("unexpected client status after forced NAT-T: %+v", status)
	}
	if status.Transport != ikev2.TransportUDPEncapsulation {
		t.Fatalf("expected the data plane on %s, got %s", ikev2.TransportUDPEncapsulation, status.Transport)
	}
	if status.RemoteAddress != loopback.natTraversal.localAddrPort() {
		t.Fatalf("expected the client to talk to the NAT-T listener %s, got %s", loopback.natTraversal.localAddrPort(), status.RemoteAddress)
	}
	if !status.LocalAddress.IsValid() || status.LocalAddress.Addr() != clientIKEAddress.Addr() {
		t.Fatalf("unexpected client local address %s (IKE source %s)", status.LocalAddress, clientIKEAddress)
	}
	if status.EstablishedAt.IsZero() || status.EstablishedAt.After(time.Now()) {
		t.Fatalf("unexpected established time: %s", status.EstablishedAt)
	}
	if !status.Configuration.RemoteAddress.IsValid() || status.Configuration.RemoteAddress != status.RemoteAddress.Addr() {
		t.Fatalf("configuration remote address %s does not match the status remote address %s", status.Configuration.RemoteAddress, status.RemoteAddress)
	}
}

func TestUDPEncapsulationTransport(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	clientAddress := netip.MustParseAddr("10.200.1.2")
	serverAddress := netip.MustParseAddr("10.200.1.1")
	loopback := listenRecordingLoopbackServer(t, false)
	server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
		options: ikev2.ServerOptions{
			LocalID:        "server.test",
			Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
		},
		clientAddress: clientAddress,
		serverAddress: serverAddress,
	}, loopback.transport)
	client, events := newLoopbackTestClient(t, ctx, loopback.loopbackServer, ikev2.ClientOptions{
		Server:         M.SocksaddrFrom(loopback.address.Addr, loopback.natTraversalPort),
		Transport:      ikev2.TransportUDPEncapsulation,
		LocalID:        "client.test",
		RemoteID:       "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
	})
	waitForSessionConfiguration(t, client, events, 10*time.Second)
	exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))

	if datagrams := loopback.ike.snapshot(); len(datagrams) != 0 {
		t.Fatalf("UDP encapsulation transport used the IKE port for %d datagrams", len(datagrams))
	}
	traffic := classifyRecordedDatagrams(t, loopback.natTraversal.snapshot(), true)
	request, response := findIKESAInitExchange(t, traffic.ike)
	if !request.packet.natTraversal || !response.packet.natTraversal {
		t.Fatal("IKE_SA_INIT on the NAT-T port is missing the non-ESP marker")
	}
	requestHashes, err := extractNATDetectionHashes(request.packet)
	if err != nil {
		t.Fatalf("parse client NAT detection: %v", err)
	}
	if bytes.Equal(requestHashes.source, natDetectionHash(request.packet.initiatorSPI, 0, request.datagram.peer)) {
		t.Fatal("client sent the real NAT_DETECTION_SOURCE_IP hash on a datagram path")
	}
	if traffic.inboundESP == 0 || traffic.outboundESP == 0 {
		t.Fatalf("ESP did not use UDP encapsulation in both directions: %+v", traffic)
	}
	status := client.Status()
	if status.Transport != ikev2.TransportUDPEncapsulation || status.RemoteAddress != loopback.natTraversal.localAddrPort() {
		t.Fatalf("unexpected client transport status: %+v", status)
	}
}
