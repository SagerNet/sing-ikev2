package test

import (
	"context"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
)

var (
	libreswanInboundBytesPattern  = regexp.MustCompile(`\binBytes=([1-9][0-9]*)\b`)
	libreswanOutboundBytesPattern = regexp.MustCompile(`\boutBytes=([1-9][0-9]*)\b`)
)

func TestLibreswanClientToServer(t *testing.T) {
	t.Parallel()
	for _, transport := range []ikev2.Transport{ikev2.TransportUDP, ikev2.TransportTCP} {
		t.Run(string(transport), func(t *testing.T) {
			t.Parallel()
			testLibreswanClientToServer(t, transport)
		})
	}
}

func testLibreswanClientToServer(t *testing.T, network ikev2.Transport) {
	t.Helper()
	requireLibreswanInterop(t)
	clientAddress := netip.MustParseAddr("10.116.0.2")
	serverAddress := netip.MustParseAddr("10.116.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	var transport ikev2.ServerTransportOptions
	var tcpPort uint16
	if network == ikev2.TransportTCP {
		listener, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatalf("listen for IKE over TCP: %v", err)
		}
		t.Cleanup(func() { _ = listener.Close() })
		transport.TCPListener = listener
		tcpPort = M.SocksaddrFromNet(listener.Addr()).Port
	} else {
		transport = listenServerTransport(t)
	}
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          serverContext,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(libreswanInteropPSK)},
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
			RemoteTCPPort:         tcpPort,
			RemoteTrafficSelector: netip.PrefixFrom(serverAddress, 32).String(),
			PresharedKey:          libreswanInteropPSK,
		},
	})
	childSALine := libreswanClient.initiate(t)
	if network == ikev2.TransportUDP && !strings.Contains(childSALine, "ESPinUDP") {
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

func TestClientToLibreswanServer(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name      string
		transport ikev2.Transport
		fallback  bool
	}{
		{"udp", ikev2.TransportUDP, false},
		{"tcp", ikev2.TransportTCP, false},
		{"tcp_fallback", ikev2.TransportUDP, true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			clientAddress := netip.MustParseAddr("10.117.0.2")
			serverAddress := netip.MustParseAddr("10.117.0.1")
			serverRoute := netip.PrefixFrom(serverAddress, 32).String()
			server := startLibreswanContainer(t, libreswanContainerOptions{
				NameSuffix:   "server",
				TemplateName: "server.conf.tmpl",
				InnerAddress: serverRoute,
				TemplateData: libreswanTemplateData{
					LocalTrafficSelector: serverRoute,
					AddressPool:          clientAddress.String() + "-" + clientAddress.String(),
					PresharedKey:         libreswanInteropPSK,
				},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			options := ikev2.ClientOptions{
				Context:        ctx,
				Logger:         newTestLogger(t, "client"),
				LocalID:        "client.test",
				RemoteID:       "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(libreswanInteropPSK)},
				Transport:      scenario.transport,
			}
			var expectedRemote netip.AddrPort
			var blackhole net.PacketConn
			expectedTransport := ikev2.TransportTCP
			switch {
			case scenario.fallback:
				udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatalf("listen for initial UDP attempt: %v", err)
				}
				t.Cleanup(func() { _ = udp.Close() })
				blackhole = udp
				expectedRemote = dockerPublishedAddress(t, server.name, "4500/tcp")
				options.Server = M.SocksaddrFromNet(udp.LocalAddr()).Unwrap()
				options.TCPFallback = true
				options.TCPFallbackPort = expectedRemote.Port()
			case scenario.transport == ikev2.TransportTCP:
				expectedRemote = dockerPublishedAddress(t, server.name, "4500/tcp")
				options.Server = M.SocksaddrFromNetIP(expectedRemote)
			default:
				expectedTransport = ikev2.TransportUDPEncapsulation
				expectedRemote = dockerPublishedAddress(t, server.name, "4500/udp")
				options.Server = M.SocksaddrFromNetIP(dockerPublishedAddress(t, server.name, "500/udp"))
				options.NATTraversalPort = expectedRemote.Port()
			}
			client, err := ikev2.NewClient(options)
			if err != nil {
				t.Fatalf("create IKEv2 client: %v", err)
			}
			t.Cleanup(func() { _ = client.Close() })
			err = client.Start()
			if err != nil {
				t.Fatalf("start IKEv2 client: %v", err)
			}
			if blackhole != nil {
				err = blackhole.SetReadDeadline(time.Now().Add(3 * time.Second))
				if err != nil {
					t.Fatal(err)
				}
				_, _, err = blackhole.ReadFrom(make([]byte, 2048))
				if err != nil {
					t.Fatalf("missing initial UDP attempt: %v", err)
				}
			}
			for {
				updated := client.StatusUpdated()
				status := client.Status()
				if status.Ready {
					if status.Transport != expectedTransport || status.RemoteAddress != expectedRemote {
						t.Fatalf("got %s to %s, expected %s to %s", status.Transport, status.RemoteAddress, expectedTransport, expectedRemote)
					}
					break
				}
				if status.LastError != nil {
					server.skipIfESPInTCPUnavailable(t)
					t.Fatalf("establish IKEv2 tunnel to Libreswan: %v", status.LastError)
				}
				select {
				case <-updated:
				case <-ctx.Done():
					t.Fatalf("establish IKEv2 tunnel to Libreswan: %v", ctx.Err())
				}
			}
			exchangeClientEcho(t, client, ctx, clientAddress, serverAddress, 1)
			assertLibreswanTrafficStatus(t, server.trafficStatus(t), netip.PrefixFrom(clientAddress, 32))
		})
	}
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
