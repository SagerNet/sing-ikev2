package test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

func TestStrongSwanRekeyOverPostQuantumIKESA(t *testing.T) {
	t.Parallel()
	requireStrongSwanPostQuantumInterop(t)
	clientAddress := netip.MustParseAddr("10.145.0.2")
	serverAddress := netip.MustParseAddr("10.145.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          serverContext,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(postQuantumPSK)},
		PostQuantum:      ikev2.PostQuantumKeyExchangeRequired,
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Logger:           newTestLogger(t, "server"),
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
		NameSuffix:   "post-quantum-rekey-client",
		TemplateName: "postquantum-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          postQuantumPSK,
			KeyExchange:           "ke1_mlkem768-ke1_none",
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
	strongSwanClient.assertNATTOnly(t)
}

func exchangePostQuantumEcho(
	t *testing.T,
	server *ikev2.Server,
	serverContext context.Context,
	client *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) {
	t.Helper()
	ping := client.startPing(t, clientAddress.String(), serverAddress.String())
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
}
