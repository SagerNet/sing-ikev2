package test

import (
	"context"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

var (
	libreswanInboundBytesPattern  = regexp.MustCompile(`\binBytes=([1-9][0-9]*)\b`)
	libreswanOutboundBytesPattern = regexp.MustCompile(`\boutBytes=([1-9][0-9]*)\b`)
)

func TestLibreswanClientToServer(t *testing.T) {
	t.Parallel()
	requireLibreswanInterop(t)
	clientAddress := netip.MustParseAddr("10.116.0.2")
	serverAddress := netip.MustParseAddr("10.116.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		PresharedKey:     []byte(libreswanInteropPSK),
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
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
		NameSuffix:   "client",
		TemplateName: "client.conf.tmpl",
		TemplateData: libreswanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          libreswanInteropPSK,
		},
	})
	childSALine := libreswanClient.initiate(t)
	if !strings.Contains(childSALine, "ESPinUDP") {
		t.Fatalf("Libreswan Child SA did not use UDP-encapsulated ESP:\n%s", childSALine)
	}
	ping := libreswanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read server inner packet: %v", err)
	}
	request, _, _, err := parseICMPEchoPacket(dataPacket)
	if err != nil {
		t.Fatalf("parse Libreswan ICMP echo request: %v", err)
	}
	if request.reply || request.sourceAddress != clientAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected Libreswan ICMP echo request: %+v", request)
	}
	reply := buildICMPEchoReply(t, dataPacket)
	err = writeServerDataPacket(server, reply)
	if err != nil {
		t.Fatalf("write server inner packet: %v", err)
	}
	ping.wait(t)
	trafficStatus := libreswanClient.trafficStatus(t)
	assertLibreswanTrafficStatus(t, trafficStatus, netip.PrefixFrom(clientAddress, 32))
}

func assertLibreswanTrafficStatus(t *testing.T, output string, expectedLease netip.Prefix) {
	t.Helper()
	var interopLine string
	for line := range strings.Lines(output) {
		if strings.Contains(line, `"interop"`) && strings.Contains(line, "type=ESP") {
			interopLine = line
			break
		}
	}
	if interopLine == "" {
		t.Fatalf("Libreswan traffic status did not report the interop ESP SA:\n%s", output)
	}
	if !strings.Contains(interopLine, "lease="+expectedLease.String()) {
		t.Fatalf("Libreswan traffic status did not report lease %s:\n%s", expectedLease, interopLine)
	}
	if !libreswanInboundBytesPattern.MatchString(interopLine) {
		t.Fatalf("Libreswan traffic status did not report non-zero inbound bytes:\n%s", interopLine)
	}
	if !libreswanOutboundBytesPattern.MatchString(interopLine) {
		t.Fatalf("Libreswan traffic status did not report non-zero outbound bytes:\n%s", interopLine)
	}
}
