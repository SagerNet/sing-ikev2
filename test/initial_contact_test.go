package test

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

func TestStrongSwanInitialContactProbesSameAuthenticatedIdentity(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	serverAddress := netip.MustParseAddr("10.122.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 180*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:         newTestLogger(t, "server"),
		Context:        serverContext,
		LocalID:        "server.test",
		Certificate:    testPKI.serverCertificatePEM,
		Key:            testPKI.serverPrivateKeyPEM,
		Authentication: ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: strongSwanEAPUsername, Password: strongSwanEAPPassword}}},
		AddressPools: []netip.Prefix{
			netip.MustParsePrefix("10.122.0.2/32"),
			netip.MustParsePrefix("10.122.0.3/32"),
		},
		Routes: []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Timing: ikev2.TimingOptions{
			RetransmissionDelays: []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond},
		},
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
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	startClient := func(nameSuffix string) *strongSwanContainer {
		return startStrongSwanContainer(t, strongSwanContainerOptions{
			NameSuffix:   "initial-contact-" + nameSuffix,
			TemplateName: "eap-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
				EAPUsername:           strongSwanEAPUsername,
				EAPPassword:           strongSwanEAPPassword,
			},
			PKI: &testPKI,
		})
	}
	firstClient := startClient("first")
	firstClient.initiate(t)
	firstAddress := strongSwanAssignedVirtualAddress(t, firstClient)
	exerciseStrongSwanClientTunnel(t, server, serverContext, firstClient, firstAddress, serverAddress)
	secondClient := startClient("second")
	secondClient.initiate(t)
	secondAddress := strongSwanAssignedVirtualAddress(t, secondClient)
	exerciseStrongSwanClientTunnel(t, server, serverContext, secondClient, secondAddress, serverAddress)
	time.Sleep(900 * time.Millisecond)
	exerciseStrongSwanClientTunnel(t, server, serverContext, firstClient, firstAddress, serverAddress)
	exerciseStrongSwanClientTunnel(t, server, serverContext, secondClient, secondAddress, serverAddress)

	pauseStrongSwanContainer(t, firstClient)
	thirdClient := startClient("third")
	thirdClient.initiate(t)
	thirdAddress := strongSwanAssignedVirtualAddress(t, thirdClient)
	if thirdAddress != firstAddress {
		t.Fatalf("new session was assigned %s instead of the released address %s", thirdAddress, firstAddress)
	}
	exerciseStrongSwanClientTunnel(t, server, serverContext, thirdClient, thirdAddress, serverAddress)
	exerciseStrongSwanClientTunnel(t, server, serverContext, secondClient, secondAddress, serverAddress)
}

func pauseStrongSwanContainer(t *testing.T, client *strongSwanContainer) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	_, err := runDockerCommand(ctx, "pause", client.name)
	cancel()
	if err != nil {
		t.Fatalf("pause strongSwan container: %v", err)
	}
	t.Cleanup(func() {
		unpauseContext, cancelUnpause := context.WithTimeout(context.Background(), 20*time.Second)
		_, unpauseError := runDockerCommand(unpauseContext, "unpause", client.name)
		cancelUnpause()
		if unpauseError != nil {
			t.Logf("unpause strongSwan container: %v", unpauseError)
		}
	})
}

func strongSwanAssignedVirtualAddress(t *testing.T, client *strongSwanContainer) netip.Addr {
	t.Helper()
	const marker = "installing new virtual IP "
	markerIndex := strings.Index(client.initiationOutput, marker)
	if markerIndex < 0 {
		t.Fatalf("strongSwan did not report an assigned virtual address:\n%s", client.initiationOutput)
	}
	remaining := client.initiationOutput[markerIndex+len(marker):]
	addressText := strings.Fields(remaining)
	if len(addressText) == 0 {
		t.Fatalf("strongSwan reported an empty virtual address:\n%s", client.initiationOutput)
	}
	assignedAddress, parseError := netip.ParseAddr(addressText[0])
	if parseError != nil {
		t.Fatalf("parse strongSwan virtual address %q: %v", addressText[0], parseError)
	}
	return assignedAddress
}

func exerciseStrongSwanClientTunnel(
	t *testing.T,
	server *ikev2.Server,
	serverContext context.Context,
	client *strongSwanContainer,
	assignedAddress netip.Addr,
	serverAddress netip.Addr,
) {
	t.Helper()
	ping := client.startPing(t, assignedAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 20*time.Second)
	dataPacket, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read inner echo request: %v", err)
	}
	request, _, _, err := parseICMPEchoPacket(dataPacket)
	if err != nil {
		t.Fatalf("parse inner echo request: %v", err)
	}
	if request.reply || request.sourceAddress != assignedAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected inner echo request: %+v", request)
	}
	reply := buildICMPEchoReply(t, dataPacket)
	err = writeServerDataPacket(server, reply)
	if err != nil {
		t.Fatalf("write inner echo reply: %v", err)
	}
	ping.wait(t)
}
