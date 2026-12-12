package test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	dualStackResolvePath = "/run/strongswan-interop-resolv.conf"
	dualStackPSK         = "sing-ikev2-dual-stack"
)

type dualStackStrongSwanEvidence struct {
	rawSA         string
	addresses     string
	xfrmStates    string
	xfrmPolicies  string
	dns           string
	strongSwanLog string
}

type dualStackXFRMEndpointPair struct {
	source      netip.Addr
	destination netip.Addr
}

type dualStackXFRMPolicy struct {
	source      netip.Prefix
	destination netip.Prefix
	direction   string
	espTunnel   bool
}

type icmpv6EchoPacket struct {
	sourceAddress      netip.Addr
	destinationAddress netip.Addr
	identifier         uint16
	sequence           uint16
	payload            []byte
	reply              bool
}

func TestStrongSwanClientToServerDualStackInner(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	clientIPv4 := netip.MustParseAddr("10.93.0.2")
	serverIPv4 := netip.MustParseAddr("10.93.0.1")
	clientIPv6 := netip.MustParseAddr("fd00:93::2")
	serverIPv6 := netip.MustParseAddr("fd00:93::1")
	dnsIPv4 := netip.MustParseAddr("10.93.0.53")
	dnsIPv6 := netip.MustParseAddr("fd00:93::53")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Logger:         newTestLogger(t, "server"),
		Context:        serverContext,
		LocalID:        "server.test",
		Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(dualStackPSK)},
		AddressPools: []netip.Prefix{
			netip.PrefixFrom(clientIPv4, 32),
			netip.PrefixFrom(clientIPv6, 128),
		},
		DNS: []netip.Addr{dnsIPv4, dnsIPv6},
		Routes: []netip.Prefix{
			netip.PrefixFrom(serverIPv4, 32),
			netip.PrefixFrom(serverIPv6, 128),
		},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create dual-stack IKEv2 server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close dual-stack IKEv2 server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start dual-stack IKEv2 server: %v", startError)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "dual-stack-inner-client",
		TemplateName: "dual-stack-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress: "host.docker.internal",
			RemoteTrafficSelector: strings.Join([]string{
				netip.PrefixFrom(serverIPv4, 32).String(),
				netip.PrefixFrom(serverIPv6, 128).String(),
			}, ", "),
			PresharedKey: dualStackPSK,
		},
		EnableIPv6: true,
		ResolveDNS: true,
	})
	strongSwanClient.initiate(t)
	waitForDualStackStrongSwanEvidence(
		t,
		strongSwanClient,
		clientIPv4,
		serverIPv4,
		clientIPv6,
		serverIPv6,
		dnsIPv4,
		dnsIPv6,
	)

	exerciseDualStackClientIPv4Echo(t, serverContext, server, strongSwanClient, clientIPv4, serverIPv4)
	exerciseDualStackClientIPv6Echo(t, serverContext, server, strongSwanClient, clientIPv6, serverIPv6)
	exerciseDualStackServerIPv4Echo(t, serverContext, server, clientIPv4, serverIPv4)
	exerciseDualStackServerIPv6Echo(t, serverContext, server, clientIPv6, serverIPv6)

	captureStats := strongSwanClient.assertNATTOnly(t)
	if captureStats.ipv4PacketCount != captureStats.capturedPacketCount {
		t.Fatalf("dual-stack inner tunnel did not keep every outer packet on IPv4: IPv4=%d captured=%d", captureStats.ipv4PacketCount, captureStats.capturedPacketCount)
	}
	if captureStats.ipv4FragmentPackets != 0 {
		t.Fatalf("dual-stack inner tunnel produced %d outer IPv4 fragments", captureStats.ipv4FragmentPackets)
	}
}

func waitForDualStackStrongSwanEvidence(
	t *testing.T,
	client *strongSwanContainer,
	clientIPv4 netip.Addr,
	serverIPv4 netip.Addr,
	clientIPv6 netip.Addr,
	serverIPv6 netip.Addr,
	dnsIPv4 netip.Addr,
	dnsIPv6 netip.Addr,
) dualStackStrongSwanEvidence {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var evidence dualStackStrongSwanEvidence
	var lastError error
	for time.Now().Before(deadline) {
		evidence, lastError = loadDualStackStrongSwanEvidence(client)
		if lastError == nil {
			lastError = validateDualStackStrongSwanEvidence(
				evidence,
				clientIPv4,
				serverIPv4,
				clientIPv6,
				serverIPv6,
				dnsIPv4,
				dnsIPv6,
			)
			if lastError == nil {
				return evidence
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("wait for real dual-stack strongSwan installation evidence: %v", lastError)
	return dualStackStrongSwanEvidence{}
}

func loadDualStackStrongSwanEvidence(client *strongSwanContainer) (dualStackStrongSwanEvidence, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	rawSA, commandError := runDockerCommand(ctx, "exec", client.name, "swanctl", "--list-sas", "--raw")
	cancel()
	if commandError != nil {
		return dualStackStrongSwanEvidence{}, E.Cause(commandError, "list dual-stack strongSwan SAs")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	addresses, commandError := runDockerCommand(ctx, "exec", client.name, "ip", "-o", "address", "show")
	cancel()
	if commandError != nil {
		return dualStackStrongSwanEvidence{}, E.Cause(commandError, "list dual-stack strongSwan addresses")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	xfrmStates, commandError := runDockerCommand(ctx, "exec", client.name, "ip", "xfrm", "state", "list", "nokeys")
	cancel()
	if commandError != nil {
		return dualStackStrongSwanEvidence{}, E.Cause(commandError, "list dual-stack strongSwan XFRM states")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	xfrmPolicies, commandError := runDockerCommand(ctx, "exec", client.name, "ip", "xfrm", "policy")
	cancel()
	if commandError != nil {
		return dualStackStrongSwanEvidence{}, E.Cause(commandError, "list dual-stack strongSwan XFRM policies")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	dns, commandError := runDockerCommand(ctx, "exec", client.name, "cat", dualStackResolvePath)
	cancel()
	if commandError != nil {
		return dualStackStrongSwanEvidence{}, E.Cause(commandError, "read controlled strongSwan DNS file")
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	strongSwanLog, commandError := runDockerCommand(ctx, "logs", client.name)
	cancel()
	if commandError != nil {
		return dualStackStrongSwanEvidence{}, E.Cause(commandError, "read dual-stack strongSwan log")
	}
	strongSwanLog += client.initiationOutput
	return dualStackStrongSwanEvidence{
		rawSA:         rawSA,
		addresses:     addresses,
		xfrmStates:    xfrmStates,
		xfrmPolicies:  xfrmPolicies,
		dns:           dns,
		strongSwanLog: strongSwanLog,
	}, nil
}

func validateDualStackStrongSwanEvidence(
	evidence dualStackStrongSwanEvidence,
	clientIPv4 netip.Addr,
	serverIPv4 netip.Addr,
	clientIPv6 netip.Addr,
	serverIPv6 netip.Addr,
	dnsIPv4 netip.Addr,
	dnsIPv6 netip.Addr,
) error {
	localVIPs, listError := dualStackRawList(evidence.rawSA, "local-vips")
	if listError != nil {
		return listError
	}
	if !sameDualStackStringSet(localVIPs, []string{clientIPv4.String(), clientIPv6.String()}) {
		return E.New(
			"raw strongSwan SA has unexpected dual VIPs: ", strings.Join(localVIPs, ", "),
			"; controlled CP log: ", dualStackControlledCPLog(evidence.strongSwanLog),
		)
	}
	localSelectors, listError := dualStackRawList(evidence.rawSA, "local-ts")
	if listError != nil {
		return listError
	}
	expectedLocalSelectors := []string{
		netip.PrefixFrom(clientIPv4, 32).String(),
		netip.PrefixFrom(clientIPv6, 128).String(),
	}
	if !sameDualStackStringSet(localSelectors, expectedLocalSelectors) {
		return E.New("raw strongSwan SA has unexpected local selectors: ", strings.Join(localSelectors, ", "))
	}
	remoteSelectors, listError := dualStackRawList(evidence.rawSA, "remote-ts")
	if listError != nil {
		return listError
	}
	expectedRemoteSelectors := []string{
		netip.PrefixFrom(serverIPv4, 32).String(),
		netip.PrefixFrom(serverIPv6, 128).String(),
	}
	if !sameDualStackStringSet(remoteSelectors, expectedRemoteSelectors) {
		return E.New("raw strongSwan SA has unexpected remote selectors: ", strings.Join(remoteSelectors, ", "))
	}
	if !dualStackOutputHasToken(evidence.addresses, netip.PrefixFrom(clientIPv4, 32).String()) ||
		!dualStackOutputHasToken(evidence.addresses, netip.PrefixFrom(clientIPv6, 128).String()) {
		return E.New("strongSwan system does not have both assigned VIP prefixes")
	}
	stateError := validateDualStackXFRMStates(evidence.xfrmStates)
	if stateError != nil {
		return stateError
	}
	policyError := validateDualStackXFRMPolicies(
		evidence.xfrmPolicies,
		netip.PrefixFrom(clientIPv4, 32),
		netip.PrefixFrom(serverIPv4, 32),
		netip.PrefixFrom(clientIPv6, 128),
		netip.PrefixFrom(serverIPv6, 128),
	)
	if policyError != nil {
		return policyError
	}
	expectedDNSServers := []netip.Addr{dnsIPv4, dnsIPv6}
	for dnsServerIndex := range expectedDNSServers {
		if !dualStackOutputHasNameserver(evidence.dns, expectedDNSServers[dnsServerIndex]) {
			return E.New("controlled strongSwan DNS file is missing nameserver ", expectedDNSServers[dnsServerIndex])
		}
	}
	expectedLogEntries := []string{
		"installing new virtual IP " + clientIPv4.String(),
		"installing new virtual IP " + clientIPv6.String(),
		"installing DNS server " + dnsIPv4.String() + " to " + dualStackResolvePath,
		"installing DNS server " + dnsIPv6.String() + " to " + dualStackResolvePath,
		"handling INTERNAL_IP4_SUBNET attribute failed",
		"handling INTERNAL_IP6_SUBNET attribute failed",
	}
	for logEntryIndex := range expectedLogEntries {
		if !strings.Contains(evidence.strongSwanLog, expectedLogEntries[logEntryIndex]) {
			return E.New("strongSwan log is missing controlled CP evidence: ", expectedLogEntries[logEntryIndex])
		}
	}
	return nil
}

func dualStackRawList(output string, field string) ([]string, error) {
	marker := field + "=["
	if strings.Count(output, marker) != 1 {
		return nil, E.New("raw strongSwan SA does not contain exactly one ", field, " list")
	}
	start := strings.Index(output, marker) + len(marker)
	endOffset := strings.IndexByte(output[start:], ']')
	if endOffset < 0 {
		return nil, E.New("raw strongSwan SA has unterminated ", field, " list")
	}
	return strings.Fields(output[start : start+endOffset]), nil
}

func dualStackControlledCPLog(output string) string {
	selected := make([]string, 0, 8)
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "CPRQ(") || strings.Contains(line, " CP(") ||
			strings.Contains(line, "INTERNAL_IP") || strings.Contains(line, "virtual IP") ||
			strings.Contains(line, "DNS server") || strings.Contains(line, "TS ") {
			selected = append(selected, line)
		}
	}
	return strings.Join(selected, " | ")
}

func sameDualStackStringSet(left []string, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	leftCopy := slices.Clone(left)
	rightCopy := slices.Clone(right)
	slices.Sort(leftCopy)
	slices.Sort(rightCopy)
	return slices.Equal(leftCopy, rightCopy)
}

func dualStackOutputHasToken(output string, expected string) bool {
	return slices.Contains(strings.Fields(output), expected)
}

func dualStackOutputHasNameserver(output string, expected netip.Addr) bool {
	return slices.ContainsFunc(strings.Split(output, "\n"), func(line string) bool {
		fields := strings.Fields(line)
		return len(fields) >= 2 && fields[0] == "nameserver" && fields[1] == expected.String()
	})
}

func validateDualStackXFRMStates(output string) error {
	if strings.Count(output, "proto esp") != 2 || strings.Count(output, "mode tunnel") != 2 ||
		strings.Count(output, "encap type espinudp") != 2 {
		return E.New("strongSwan did not install exactly one NAT-T ESP state pair")
	}
	endpoints := make([]dualStackXFRMEndpointPair, 0, 2)
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "src ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] != "src" || fields[2] != "dst" {
			return E.New("unexpected XFRM state endpoint line")
		}
		source, parseError := netip.ParseAddr(fields[1])
		if parseError != nil {
			return E.Cause(parseError, "parse XFRM state source")
		}
		destination, parseError := netip.ParseAddr(fields[3])
		if parseError != nil {
			return E.Cause(parseError, "parse XFRM state destination")
		}
		if !source.Is4() || !destination.Is4() {
			return E.New("dual-stack inner XFRM state has a non-IPv4 outer endpoint")
		}
		endpoints = append(endpoints, dualStackXFRMEndpointPair{source: source, destination: destination})
	}
	if len(endpoints) != 2 || endpoints[0].source != endpoints[1].destination || endpoints[0].destination != endpoints[1].source {
		return E.New("strongSwan XFRM state endpoints are not one reversed IPv4 pair")
	}
	return nil
}

func validateDualStackXFRMPolicies(
	output string,
	clientIPv4 netip.Prefix,
	serverIPv4 netip.Prefix,
	clientIPv6 netip.Prefix,
	serverIPv6 netip.Prefix,
) error {
	policies, parseError := parseDualStackXFRMPolicies(output)
	if parseError != nil {
		return parseError
	}
	expected := []dualStackXFRMPolicy{
		{source: clientIPv4, destination: serverIPv4, direction: "out", espTunnel: true},
		{source: serverIPv4, destination: clientIPv4, direction: "in", espTunnel: true},
		{source: clientIPv6, destination: serverIPv6, direction: "out", espTunnel: true},
		{source: serverIPv6, destination: clientIPv6, direction: "in", espTunnel: true},
	}
	for expectedIndex := range expected {
		if !slices.Contains(policies, expected[expectedIndex]) {
			return E.New("strongSwan XFRM policy is missing dual-stack selector ", expected[expectedIndex].source, " -> ", expected[expectedIndex].destination, " dir ", expected[expectedIndex].direction)
		}
	}
	return nil
}

func parseDualStackXFRMPolicies(output string) ([]dualStackXFRMPolicy, error) {
	policies := make([]dualStackXFRMPolicy, 0, 6)
	var current dualStackXFRMPolicy
	currentSet := false
	templateOpen := false
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "src ") {
			if currentSet {
				policies = append(policies, current)
			}
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[0] != "src" || fields[2] != "dst" {
				return nil, E.New("unexpected XFRM policy selector line")
			}
			source, parseError := netip.ParsePrefix(fields[1])
			if parseError != nil {
				return nil, E.Cause(parseError, "parse XFRM policy source")
			}
			destination, parseError := netip.ParsePrefix(fields[3])
			if parseError != nil {
				return nil, E.Cause(parseError, "parse XFRM policy destination")
			}
			current = dualStackXFRMPolicy{source: source, destination: destination}
			currentSet = true
			templateOpen = false
			continue
		}
		if !currentSet {
			continue
		}
		if strings.HasPrefix(line, "dir ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				current.direction = fields[1]
			}
		}
		if strings.HasPrefix(line, "tmpl ") {
			templateOpen = true
		}
		if templateOpen && strings.HasPrefix(line, "proto esp ") && strings.Contains(line, " mode tunnel") {
			current.espTunnel = true
		}
	}
	if currentSet {
		policies = append(policies, current)
	}
	return policies, nil
}

func exerciseDualStackClientIPv4Echo(
	t *testing.T,
	ctx context.Context,
	server *ikev2.Server,
	client *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) {
	t.Helper()
	ping := client.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(ctx, 15*time.Second)
	packet, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read dual-stack client IPv4 echo request: %v", readError)
	}
	echo, _, _, parseError := parseICMPEchoPacket(packet)
	if parseError != nil {
		t.Fatalf("parse dual-stack client IPv4 echo request: %v", parseError)
	}
	if echo.reply || echo.sourceAddress != clientAddress || echo.destinationAddress != serverAddress {
		t.Fatalf("unexpected dual-stack client IPv4 echo request: %+v", echo)
	}
	writeError := writeServerDataPacket(server, buildICMPEchoReply(t, packet))
	if writeError != nil {
		t.Fatalf("write dual-stack client IPv4 echo reply: %v", writeError)
	}
	ping.wait(t)
}

func exerciseDualStackClientIPv6Echo(
	t *testing.T,
	ctx context.Context,
	server *ikev2.Server,
	client *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) {
	t.Helper()
	ping := client.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(ctx, 15*time.Second)
	packet, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read dual-stack client IPv6 echo request: %v", readError)
	}
	echo, parseError := parseICMPv6EchoPacket(packet)
	if parseError != nil {
		t.Fatalf("parse dual-stack client IPv6 echo request: %v", parseError)
	}
	if echo.reply || echo.sourceAddress != clientAddress || echo.destinationAddress != serverAddress {
		t.Fatalf("unexpected dual-stack client IPv6 echo request: %+v", echo)
	}
	writeError := writeServerDataPacket(server, buildICMPv6EchoReply(t, packet))
	if writeError != nil {
		t.Fatalf("write dual-stack client IPv6 echo reply: %v", writeError)
	}
	ping.wait(t)
}

func exerciseDualStackServerIPv4Echo(
	t *testing.T,
	ctx context.Context,
	server *ikev2.Server,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) {
	t.Helper()
	request := buildICMPEchoRequest(t, serverAddress, clientAddress, 0x9304, 1, []byte("dual-stack-server-ipv4"))
	writeError := writeServerDataPacket(server, request)
	if writeError != nil {
		t.Fatalf("write dual-stack server IPv4 echo request: %v", writeError)
	}
	readContext, cancelRead := context.WithTimeout(ctx, 15*time.Second)
	reply, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read dual-stack server IPv4 echo reply: %v", readError)
	}
	validationError := validateICMPEchoReply(request, reply)
	if validationError != nil {
		t.Fatalf("validate dual-stack server IPv4 echo reply: %v", validationError)
	}
}

func exerciseDualStackServerIPv6Echo(
	t *testing.T,
	ctx context.Context,
	server *ikev2.Server,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) {
	t.Helper()
	request := buildICMPv6EchoRequest(t, serverAddress, clientAddress, 0x9306, 1, []byte("dual-stack-server-ipv6"))
	writeError := writeServerDataPacket(server, request)
	if writeError != nil {
		t.Fatalf("write dual-stack server IPv6 echo request: %v", writeError)
	}
	readContext, cancelRead := context.WithTimeout(ctx, 15*time.Second)
	reply, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read dual-stack server IPv6 echo reply: %v", readError)
	}
	validationError := validateICMPv6EchoReply(request, reply)
	if validationError != nil {
		t.Fatalf("validate dual-stack server IPv6 echo reply: %v", validationError)
	}
}

func buildICMPv6EchoRequest(
	t *testing.T,
	sourceAddress netip.Addr,
	destinationAddress netip.Addr,
	identifier uint16,
	sequence uint16,
	payload []byte,
) []byte {
	t.Helper()
	if !sourceAddress.Is6() || !destinationAddress.Is6() {
		t.Fatal("ICMPv6 echo helper requires IPv6 addresses")
	}
	icmpLength := 8 + len(payload)
	if icmpLength > 65535 {
		t.Fatal("ICMPv6 echo request is too large")
	}
	packet := make([]byte, 40+icmpLength)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(icmpLength))
	packet[6] = 58
	packet[7] = 64
	sourceBytes := sourceAddress.As16()
	destinationBytes := destinationAddress.As16()
	copy(packet[8:24], sourceBytes[:])
	copy(packet[24:40], destinationBytes[:])
	packet[40] = 128
	binary.BigEndian.PutUint16(packet[44:46], identifier)
	binary.BigEndian.PutUint16(packet[46:48], sequence)
	copy(packet[48:], payload)
	binary.BigEndian.PutUint16(packet[42:44], icmpv6Checksum(sourceAddress, destinationAddress, packet[40:]))
	return packet
}

func buildICMPv6EchoReply(t *testing.T, request []byte) []byte {
	t.Helper()
	requestEcho, parseError := parseICMPv6EchoPacket(request)
	if parseError != nil {
		t.Fatalf("parse ICMPv6 echo request before reply: %v", parseError)
	}
	if requestEcho.reply {
		t.Fatal("cannot reply to an ICMPv6 echo reply")
	}
	reply := append([]byte(nil), request...)
	copy(reply[8:24], request[24:40])
	copy(reply[24:40], request[8:24])
	reply[40] = 129
	reply[42] = 0
	reply[43] = 0
	binary.BigEndian.PutUint16(reply[42:44], icmpv6Checksum(requestEcho.destinationAddress, requestEcho.sourceAddress, reply[40:]))
	return reply
}

func validateICMPv6EchoReply(request []byte, reply []byte) error {
	requestEcho, parseError := parseICMPv6EchoPacket(request)
	if parseError != nil {
		return E.Cause(parseError, "parse ICMPv6 echo request")
	}
	replyEcho, parseError := parseICMPv6EchoPacket(reply)
	if parseError != nil {
		return E.Cause(parseError, "parse ICMPv6 echo reply")
	}
	if requestEcho.reply || !replyEcho.reply ||
		requestEcho.sourceAddress != replyEcho.destinationAddress ||
		requestEcho.destinationAddress != replyEcho.sourceAddress ||
		requestEcho.identifier != replyEcho.identifier ||
		requestEcho.sequence != replyEcho.sequence ||
		!bytes.Equal(requestEcho.payload, replyEcho.payload) {
		return E.New("ICMPv6 echo reply does not match request")
	}
	return nil
}

func parseICMPv6EchoPacket(packet []byte) (icmpv6EchoPacket, error) {
	if len(packet) < 48 || packet[0]>>4 != 6 {
		return icmpv6EchoPacket{}, E.New("invalid IPv6 echo packet header")
	}
	payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
	if payloadLength != len(packet)-40 || packet[6] != 58 {
		return icmpv6EchoPacket{}, E.New("invalid IPv6 echo payload length or next header")
	}
	sourceAddress, validSource := netip.AddrFromSlice(packet[8:24])
	destinationAddress, validDestination := netip.AddrFromSlice(packet[24:40])
	if !validSource || !sourceAddress.Is6() || !validDestination || !destinationAddress.Is6() {
		return icmpv6EchoPacket{}, E.New("invalid ICMPv6 echo addresses")
	}
	icmpPacket := packet[40:]
	if icmpPacket[1] != 0 || (icmpPacket[0] != 128 && icmpPacket[0] != 129) {
		return icmpv6EchoPacket{}, E.New("packet is not an ICMPv6 echo request or reply")
	}
	if icmpv6Checksum(sourceAddress, destinationAddress, icmpPacket) != 0 {
		return icmpv6EchoPacket{}, E.New("invalid ICMPv6 echo checksum")
	}
	return icmpv6EchoPacket{
		sourceAddress:      sourceAddress,
		destinationAddress: destinationAddress,
		identifier:         binary.BigEndian.Uint16(icmpPacket[4:6]),
		sequence:           binary.BigEndian.Uint16(icmpPacket[6:8]),
		payload:            append([]byte(nil), icmpPacket[8:]...),
		reply:              icmpPacket[0] == 129,
	}, nil
}

func icmpv6Checksum(sourceAddress netip.Addr, destinationAddress netip.Addr, packet []byte) uint16 {
	pseudoPacket := make([]byte, 40+len(packet))
	sourceBytes := sourceAddress.As16()
	destinationBytes := destinationAddress.As16()
	copy(pseudoPacket[0:16], sourceBytes[:])
	copy(pseudoPacket[16:32], destinationBytes[:])
	binary.BigEndian.PutUint32(pseudoPacket[32:36], uint32(len(packet)))
	pseudoPacket[39] = 58
	copy(pseudoPacket[40:], packet)
	return internetChecksum(pseudoPacket)
}
