package test

import (
	"context"
	"net/netip"
	"strconv"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestClientChildRekeyByStrongSwanServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	serverAddress := netip.MustParseAddr("10.123.0.1")
	clientAddress := netip.MustParseAddr("10.123.0.2")
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "client-rekey-server",
		TemplateName: "rekey-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverAddress.String() + "/32",
			AddressPool:          clientAddress.String() + "/32",
			PresharedKey:         strongSwanInteropPSK,
		},
		InnerAddress:        serverAddress.String() + "/32",
		PublishDynamicPorts: true,
	})
	clientContext, cancelClient := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancelClient)
	configurations := make(chan ikev2.TunnelConfiguration, 4)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  clientContext,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		Dialer:   &clientLifecycleDialer{Dialer: N.SystemDialer, ikeAddress: strongSwanServer.ikeAddress, nattAddress: strongSwanServer.nattAddress},
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(strongSwanInteropPSK),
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
	waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	strongSwanServer.waitForInstalledChild(t)
	for attempt := 1; attempt <= 6; attempt++ {
		exchangeClientEcho(t, client, clientContext, clientAddress, serverAddress, attempt)
		if attempt == 6 {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	select {
	case <-configurations:
		t.Fatal("client reestablished instead of rekeying in place")
	default:
	}
}

func exchangeClientEcho(
	t *testing.T,
	client *ikev2.Client,
	clientContext context.Context,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	sequence int,
) {
	t.Helper()
	request := buildICMPEchoRequest(t,
		clientAddress,
		serverAddress,
		0x5a00,
		uint16(sequence),
		[]byte("sing-ikev2-client-rekey-"+strconv.Itoa(sequence)),
	)
	started := time.Now()
	var lastReadError error
	for attempt := 1; attempt <= 15; attempt++ {
		if attempt > 1 {
			t.Logf("client echo %d got no reply within %s, sending attempt %d", sequence, time.Since(started).Round(time.Millisecond), attempt)
		}
		writeError := writeClientDataPacket(client, request)
		if writeError != nil {
			t.Fatalf("write client echo %d: %v", sequence, writeError)
		}
		readContext, cancelRead := context.WithTimeout(clientContext, time.Second)
		for {
			reply, readError := readClientDataPacket(readContext, client)
			if readError != nil {
				if clientContext.Err() != nil {
					cancelRead()
					t.Fatalf("read client echo reply %d: %v", sequence, readError)
				}
				if readContext.Err() == nil {
					lastReadError = readError
					<-readContext.Done()
				}
				break
			}
			validateError := validateICMPEchoReply(request, reply)
			if validateError == nil {
				cancelRead()
				return
			}
			replyEcho, _, _, parseError := parseICMPEchoPacket(reply)
			if parseError != nil || replyEcho.identifier == 0x5a00 && replyEcho.sequence == uint16(sequence) {
				cancelRead()
				t.Fatalf("invalid reply to client echo %d: %v", sequence, validateError)
			}
			t.Logf("discard late client echo reply %04x/%d while waiting for %d", replyEcho.identifier, replyEcho.sequence, sequence)
		}
		cancelRead()
	}
	t.Fatalf("no reply to client echo %d after 15 attempts over %s; last read error: %v", sequence, time.Since(started).Round(time.Millisecond), lastReadError)
}
