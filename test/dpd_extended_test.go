package test

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"slices"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

type dpdTaggedEnvironment struct {
	serverContext context.Context
	server        *ikev2.Server
	client        *strongSwanContainer
	clientAddress netip.Addr
	serverAddress netip.Addr
}

type dpdRequestRound struct {
	key       dpdExchangeKey
	requests  int
	responses int
}

func TestGoActiveDPDFirstResponseLossGCM(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &dpdPacketRecorder{
		dropFirstActiveResponse:         true,
		activeResponseDroppedObserved:   make(chan struct{}),
		activeResponseDeliveredObserved: make(chan struct{}),
	}
	environment := startDPDTaggedEnvironment(
		t,
		"dpd-active-loss-gcm",
		netip.MustParseAddr("10.110.0.2"),
		netip.MustParseAddr("10.110.0.1"),
		0,
		ikev2.TimingOptions{DPDInterval: time.Second},
		recorder,
	)
	recorder.startObservingActive()
	initial := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(rekeySASnapshot) bool { return true })
	assertRekeyRawIKEAlgorithm(t, initial.raw, "AES_GCM_16", "")
	baselineAt, _, foundBaseline := latestDPDInboundESP(recorder.snapshot())
	if !foundBaseline {
		t.Fatal("DPD recorder did not observe baseline ESP before active response-loss acceptance")
	}
	waitForDPDSignal(t, recorder.activeResponseDroppedObserved, 4*time.Second, "first dropped active DPD response")
	waitForDPDSignal(t, recorder.activeResponseDeliveredObserved, 3*time.Second, "cached active DPD response")
	time.Sleep(250 * time.Millisecond)
	firstKey := assertDPDActiveResponseLossSuccess(t, recorder.snapshot(), baselineAt, time.Second, initial.snapshot.ike)
	pump := startRekeyTrafficPump(
		t,
		environment.serverContext,
		environment.server,
		environment.clientAddress,
		environment.clientAddress,
		environment.serverAddress,
	)
	exerciseStableRekeyTraffic(t, pump, environment.client, environment.clientAddress, environment.serverAddress, 0xb100)
	secondKey := waitForDPDNextSuccessfulRequest(t, recorder, firstKey, 9*time.Second)
	if secondKey.initiatorSPI != firstKey.initiatorSPI || secondKey.responderSPI != firstKey.responderSPI ||
		secondKey.messageID != firstKey.messageID+1 {
		t.Fatalf("active DPD did not continue the same local MID space: first=%+v second=%+v", firstKey, secondKey)
	}
	exerciseStableRekeyTraffic(t, pump, environment.client, environment.clientAddress, environment.serverAddress, 0xb110)
	pump.assertHealthy(t)
	finalEvidence := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(snapshot rekeySASnapshot) bool {
		return snapshot == initial.snapshot
	})
	assertRekeyRawIKEAlgorithm(t, finalEvidence.raw, "AES_GCM_16", "")
	assertDPDActiveResponseLossFinal(t, recorder.snapshot(), firstKey, secondKey)
	capturePath := environment.client.stopCapture(t)
	assertDPDTaggedCapture(t, capturePath, 0)
	assertDPDActiveResponseLossFinalCapture(t, capturePath, firstKey, secondKey)
}

func TestInboundESPDefersActiveDPDFromLastPacket(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &dpdPacketRecorder{}
	environment := startDPDTaggedEnvironment(
		t,
		"dpd-inbound-esp-activity",
		netip.MustParseAddr("10.112.0.2"),
		netip.MustParseAddr("10.112.0.1"),
		0,
		ikev2.TimingOptions{DPDInterval: time.Second},
		recorder,
	)
	recorder.startObservingActive()
	burstStartedAt := deliverDPDInboundOnlyBurst(t, environment)
	var firstInboundAt time.Time
	var lastInboundAt time.Time
	datagrams := recorder.snapshot()
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if !isDPDInboundESP(datagram) || datagram.recordedAt.Before(burstStartedAt) {
			continue
		}
		if firstInboundAt.IsZero() {
			firstInboundAt = datagram.recordedAt
		}
		lastInboundAt = datagram.recordedAt
	}
	inboundSpan := lastInboundAt.Sub(firstInboundAt)
	if inboundSpan <= time.Second {
		t.Fatalf("inbound-only ESP burst spanned %v, expected longer than the DPD interval", inboundSpan)
	}
	var requestAt time.Time
	deadline := time.Now().Add(3 * time.Second)
	for requestAt.IsZero() {
		datagrams = recorder.snapshot()
		for datagramIndex := range datagrams {
			datagram := datagrams[datagramIndex]
			if !isDPDLocalRequest(datagram) || datagram.recordedAt.Before(firstInboundAt) {
				continue
			}
			if !datagram.recordedAt.After(lastInboundAt) {
				t.Fatalf("Go emitted active DPD %v into the %v inbound-only ESP burst", datagram.recordedAt.Sub(firstInboundAt), inboundSpan)
			}
			requestAt = datagram.recordedAt
			break
		}
		if requestAt.IsZero() {
			if time.Now().After(deadline) {
				t.Fatal("Go did not emit active DPD after inbound ESP stopped")
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	assertDPDIdleDelay(t, requestAt.Sub(lastInboundAt), time.Second)
	exerciseDPDInnerTraffic(
		t,
		environment.serverContext,
		environment.server,
		environment.client,
		environment.clientAddress,
		environment.serverAddress,
		0xb210,
	)
	capturePath := environment.client.stopCapture(t)
	assertDPDTaggedCapture(t, capturePath, 0)
}

func TestNATKeepaliveDoesNotDeferActiveDPD(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &dpdPacketRecorder{
		activeResponseDeliveredObserved: make(chan struct{}),
	}
	environment := startDPDTaggedEnvironment(
		t,
		"dpd-nat-keepalive",
		netip.MustParseAddr("10.113.0.2"),
		netip.MustParseAddr("10.113.0.1"),
		1,
		ikev2.TimingOptions{DPDInterval: 3 * time.Second},
		recorder,
	)
	recorder.startObservingActive()
	baselineAt, baselineRemote, foundBaseline := latestDPDInboundESP(recorder.snapshot())
	if !foundBaseline {
		t.Fatal("DPD recorder did not observe the baseline inbound ESP packet")
	}
	waitForDPDSignal(t, recorder.activeResponseDeliveredObserved, 6*time.Second, "active DPD while NAT keepalives arrive")
	datagrams := recorder.snapshot()
	requests := dpdLocalRequestsForFirstKey(t, datagrams)
	firstRequestAt := requests[0].recordedAt
	keepaliveCount := 0
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if datagram.direction != dpdDatagramIncoming || datagram.recordedAt.Before(baselineAt) ||
			datagram.recordedAt.After(firstRequestAt) || len(datagram.packet) != 1 || datagram.packet[0] != 0xff {
			continue
		}
		keepaliveCount++
		if datagram.remote != baselineRemote {
			t.Fatalf("NAT keepalive changed the authenticated NAT-T outer tuple: %s != %s", datagram.remote, baselineRemote)
		}
	}
	if keepaliveCount < 1 {
		t.Fatal("strongSwan sent no bare NAT keepalive before active DPD")
	}
	assertDPDIdleDelay(t, firstRequestAt.Sub(baselineAt), 3*time.Second)
	exerciseDPDInnerTraffic(
		t,
		environment.serverContext,
		environment.server,
		environment.client,
		environment.clientAddress,
		environment.serverAddress,
		0xb300,
	)
	capturePath := environment.client.stopCapture(t)
	assertDPDTaggedCapture(t, capturePath, keepaliveCount)
}

func startDPDTaggedEnvironment(
	t *testing.T,
	nameSuffix string,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	nattKeepAliveSeconds int,
	timing ikev2.TimingOptions,
	recorder *dpdPacketRecorder,
) dpdTaggedEnvironment {
	t.Helper()
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	serverContext, cancelServer := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancelServer)
	transport := listenDPDServerTransport(t, recorder)
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Context:          serverContext,
		Timing:           timing,
		LocalID:          "server.test",
		Certificate:      testPKI.serverCertificateChainPEM,
		Key:              testPKI.serverPrivateKeyPEM,
		Authentication:   ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Logger:           newTestLogger(t, "server"),
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create tagged DPD server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close tagged DPD server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start tagged DPD server: %v", startError)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:          nameSuffix,
		TemplateName:        "rekey-client.conf.tmpl",
		NATKeepAliveSeconds: nattKeepAliveSeconds,
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: serverAddress.String() + "/32",
		},
		PKI: &testPKI,
	})
	strongSwanClient.initiate(t)
	establishRekeyTraffic(t, serverContext, server, strongSwanClient, clientAddress, serverAddress)
	return dpdTaggedEnvironment{
		serverContext: serverContext,
		server:        server,
		client:        strongSwanClient,
		clientAddress: clientAddress,
		serverAddress: serverAddress,
	}
}

func deliverDPDInboundOnlyBurst(t *testing.T, environment dpdTaggedEnvironment) time.Time {
	t.Helper()
	ctx, cancelCommand := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelCommand()
	command := exec.CommandContext(
		ctx,
		"docker",
		"exec",
		environment.client.name,
		"ping",
		"-n",
		"-c",
		"8",
		"-i",
		"0.25",
		"-W",
		"1",
		"-I",
		environment.clientAddress.String(),
		environment.serverAddress.String(),
	)
	startedAt := time.Now()
	startError := command.Start()
	if startError != nil {
		t.Fatalf("start inbound-only DPD activity ping: %v", startError)
	}
	readContext, cancelRead := context.WithTimeout(environment.serverContext, 5*time.Second)
	defer cancelRead()
	for echoIndex := range 8 {
		dataPacket, readError := readServerDataPacket(readContext, environment.server)
		if readError != nil {
			t.Fatalf("read inbound-only DPD activity packet %d: %v", echoIndex, readError)
		}
		echo, _, _, parseError := parseICMPEchoPacket(dataPacket)
		if parseError != nil {
			t.Fatalf("parse inbound-only DPD activity packet %d: %v", echoIndex, parseError)
		}
		if echo.reply || echo.sourceAddress != environment.clientAddress ||
			echo.destinationAddress != environment.serverAddress {
			t.Fatalf("unexpected inbound-only DPD activity packet %d: %+v", echoIndex, echo)
		}
	}
	waitError := command.Wait()
	var exitError *exec.ExitError
	if !errors.As(waitError, &exitError) || exitError.ExitCode() != 1 {
		t.Fatalf("inbound-only DPD activity ping did not end with no reply: %v", waitError)
	}
	return startedAt
}

func waitForDPDSignal(t *testing.T, signal <-chan struct{}, timeout time.Duration, description string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-signal:
	case <-timer.C:
		t.Fatalf("time out waiting for %s", description)
	}
}

func isDPDInboundESP(datagram dpdRecordedDatagram) bool {
	return datagram.direction == dpdDatagramIncoming && !datagram.parsedIKE && datagram.parseError == nil &&
		len(datagram.packet) >= 8
}

func latestDPDInboundESP(datagrams []dpdRecordedDatagram) (time.Time, string, bool) {
	var recordedAt time.Time
	remote := ""
	found := false
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if !isDPDInboundESP(datagram) {
			continue
		}
		recordedAt = datagram.recordedAt
		remote = datagram.remote
		found = true
	}
	return recordedAt, remote, found
}

func isDPDLocalRequest(datagram dpdRecordedDatagram) bool {
	return datagram.observed && datagram.direction == dpdDatagramOutgoing && datagram.parsedIKE &&
		datagram.parseError == nil && isDPDProtectedInformational(datagram.ikePacket) &&
		datagram.ikePacket.flags&(dpdFlagInitiator|dpdFlagResponse) == 0
}

func dpdLocalRequestKeys(datagrams []dpdRecordedDatagram) []dpdExchangeKey {
	keys := make([]dpdExchangeKey, 0, 4)
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if !isDPDLocalRequest(datagram) {
			continue
		}
		key := dpdIKEExchangeKey(datagram.ikePacket)
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	return keys
}

func dpdLocalRequestsForFirstKey(t *testing.T, datagrams []dpdRecordedDatagram) []dpdRecordedDatagram {
	t.Helper()
	keys := dpdLocalRequestKeys(datagrams)
	if len(keys) == 0 {
		t.Fatal("DPD recorder did not observe a Go protected empty INFORMATIONAL request")
	}
	return matchingDPDDatagrams(datagrams, dpdDatagramOutgoing, keys[0], 0, dpdFlagInitiator|dpdFlagResponse)
}

func assertDPDIdleDelay(t *testing.T, delay time.Duration, interval time.Duration) {
	t.Helper()
	if delay < interval-50*time.Millisecond || delay > interval+750*time.Millisecond {
		t.Fatalf("Go started active DPD %v after the last authenticated inbound activity, expected about %v", delay, interval)
	}
}

func assertDPDActiveResponseLossSuccess(
	t *testing.T,
	datagrams []dpdRecordedDatagram,
	baselineAt time.Time,
	interval time.Duration,
	ikePair rekeyIKEPair,
) dpdExchangeKey {
	t.Helper()
	requests := dpdLocalRequestsForFirstKey(t, datagrams)
	key := dpdIKEExchangeKey(requests[0].ikePacket)
	if key.initiatorSPI != ikePair.initiator || key.responderSPI != ikePair.responder {
		t.Fatalf("active DPD used the wrong IKE SA: %+v != %+v", key, ikePair)
	}
	if len(requests) != 2 {
		t.Fatalf("Go sent %d active DPD requests after one response loss, expected exactly two", len(requests))
	}
	responses := matchingDPDDatagrams(datagrams, dpdDatagramIncoming, key, dpdFlagInitiator|dpdFlagResponse, 0)
	if len(responses) != 2 {
		t.Fatalf("strongSwan sent %d active DPD response rounds, expected an original and cached response", len(responses))
	}
	if !bytes.Equal(requests[0].packet, requests[1].packet) {
		t.Fatal("Go active DPD request changed bytes across retransmission")
	}
	if !bytes.Equal(responses[0].packet, responses[1].packet) {
		t.Fatal("strongSwan active DPD cached response changed bytes across retransmission")
	}
	if !responses[0].dropped || responses[1].dropped {
		t.Fatalf("unexpected active DPD response-loss sequence: first=%t second=%t", responses[0].dropped, responses[1].dropped)
	}
	retransmissionDelay := requests[1].recordedAt.Sub(requests[0].recordedAt)
	if retransmissionDelay < 350*time.Millisecond || retransmissionDelay > 800*time.Millisecond {
		t.Fatalf("Go retransmitted active DPD after %v, expected about 500ms", retransmissionDelay)
	}
	assertDPDIdleDelay(t, requests[0].recordedAt.Sub(baselineAt), interval)
	return key
}

func waitForDPDNextSuccessfulRequest(
	t *testing.T,
	recorder *dpdPacketRecorder,
	firstKey dpdExchangeKey,
	timeout time.Duration,
) dpdExchangeKey {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		datagrams := recorder.snapshot()
		keys := dpdLocalRequestKeys(datagrams)
		for keyIndex := range keys {
			key := keys[keyIndex]
			if key == firstKey {
				continue
			}
			responses := matchingDPDDatagrams(datagrams, dpdDatagramIncoming, key, dpdFlagInitiator|dpdFlagResponse, 0)
			for responseIndex := range responses {
				if !responses[responseIndex].dropped {
					return key
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("time out waiting for the next successful Go active DPD request")
	return dpdExchangeKey{}
}

func assertDPDActiveResponseLossFinal(
	t *testing.T,
	datagrams []dpdRecordedDatagram,
	firstKey dpdExchangeKey,
	secondKey dpdExchangeKey,
) {
	t.Helper()
	keys := dpdLocalRequestKeys(datagrams)
	if len(keys) < 2 || keys[0] != firstKey || keys[1] != secondKey {
		t.Fatalf("active DPD emitted unexpected local request keys after success: %v", keys)
	}
	firstRequests := matchingDPDDatagrams(datagrams, dpdDatagramOutgoing, firstKey, 0, dpdFlagInitiator|dpdFlagResponse)
	firstResponses := matchingDPDDatagrams(datagrams, dpdDatagramIncoming, firstKey, dpdFlagInitiator|dpdFlagResponse, 0)
	if len(firstRequests) != 2 || len(firstResponses) != 2 {
		t.Fatalf("unexpected final first active DPD round: %d/%d", len(firstRequests), len(firstResponses))
	}
	if !bytes.Equal(firstRequests[0].packet, firstRequests[1].packet) ||
		!bytes.Equal(firstResponses[0].packet, firstResponses[1].packet) {
		t.Fatal("first active DPD request or cached response changed bytes at final verification")
	}
	if !firstResponses[0].dropped || firstResponses[1].dropped {
		t.Fatalf("unexpected final first active DPD delivery state: %t/%t", firstResponses[0].dropped, firstResponses[1].dropped)
	}
	rounds := make([]dpdRequestRound, 0, len(keys))
	for keyIndex := range keys {
		key := keys[keyIndex]
		requests := matchingDPDDatagrams(datagrams, dpdDatagramOutgoing, key, 0, dpdFlagInitiator|dpdFlagResponse)
		responses := matchingDPDDatagrams(datagrams, dpdDatagramIncoming, key, dpdFlagInitiator|dpdFlagResponse, 0)
		if keyIndex > 0 && slices.ContainsFunc(responses, func(response dpdRecordedDatagram) bool { return response.dropped }) {
			t.Fatalf("response to active DPD round %d was dropped", keyIndex)
		}
		rounds = append(rounds, dpdRequestRound{key: key, requests: len(requests), responses: len(responses)})
	}
	assertDPDFollowingRounds(t, "recorded", rounds)
}

func assertDPDActiveResponseLossFinalCapture(
	t *testing.T,
	path string,
	firstKey dpdExchangeKey,
	secondKey dpdExchangeKey,
) {
	t.Helper()
	capture, captureError := readFragmentationCapture(path)
	if captureError != nil {
		t.Fatalf("read final active DPD response-loss capture: %v", captureError)
	}
	keys := make([]dpdExchangeKey, 0, 4)
	requestPackets := map[dpdExchangeKey][][]byte{}
	responsePackets := map[dpdExchangeKey][][]byte{}
	for packetIndex := range capture.ikePackets {
		packet := capture.ikePackets[packetIndex]
		if !isDPDProtectedInformational(packet) {
			continue
		}
		key := dpdIKEExchangeKey(packet)
		switch packet.flags & (dpdFlagInitiator | dpdFlagResponse) {
		case 0:
			if !slices.Contains(keys, key) {
				keys = append(keys, key)
			}
			requestPackets[key] = append(requestPackets[key], append([]byte(nil), packet.raw...))
		case dpdFlagInitiator | dpdFlagResponse:
			responsePackets[key] = append(responsePackets[key], append([]byte(nil), packet.raw...))
		}
	}
	firstIndex := slices.Index(keys, firstKey)
	if firstIndex < 0 || firstIndex+1 >= len(keys) || keys[firstIndex+1] != secondKey {
		t.Fatalf("unexpected captured active DPD request keys: %v", keys)
	}
	keys = keys[firstIndex:]
	if len(requestPackets[firstKey]) != 2 || len(responsePackets[firstKey]) != 2 {
		t.Fatalf("unexpected captured first active DPD round: %d/%d", len(requestPackets[firstKey]), len(responsePackets[firstKey]))
	}
	if !bytes.Equal(requestPackets[firstKey][0], requestPackets[firstKey][1]) ||
		!bytes.Equal(responsePackets[firstKey][0], responsePackets[firstKey][1]) {
		t.Fatal("captured first active DPD request or cached response changed bytes")
	}
	rounds := make([]dpdRequestRound, 0, len(keys))
	for keyIndex := range keys {
		key := keys[keyIndex]
		rounds = append(rounds, dpdRequestRound{key: key, requests: len(requestPackets[key]), responses: len(responsePackets[key])})
	}
	assertDPDFollowingRounds(t, "captured", rounds)
}

func assertDPDFollowingRounds(t *testing.T, source string, rounds []dpdRequestRound) {
	t.Helper()
	for roundIndex := 1; roundIndex < len(rounds); roundIndex++ {
		previous := rounds[roundIndex-1].key
		round := rounds[roundIndex]
		if round.key.initiatorSPI != previous.initiatorSPI || round.key.responderSPI != previous.responderSPI ||
			round.key.messageID != previous.messageID+1 {
			t.Fatalf("%s active DPD round %d did not continue the local MID space: previous=%+v current=%+v", source, roundIndex, previous, round.key)
		}
		if round.requests != 1 || round.responses > 1 {
			t.Fatalf(
				"%s active DPD round %d has %d requests and %d responses, expected one request and at most one response",
				source,
				roundIndex,
				round.requests,
				round.responses,
			)
		}
		if round.responses == 0 && roundIndex != len(rounds)-1 {
			t.Fatalf("%s active DPD round %d has no response but a later round started", source, roundIndex)
		}
	}
}

func assertDPDTaggedCapture(t *testing.T, path string, minKeepalives int) {
	t.Helper()
	capture, captureError := readFragmentationCapture(path)
	if captureError != nil {
		t.Fatalf("read tagged DPD packet capture: %v", captureError)
	}
	if capture.udp500Packets == 0 || capture.ike4500Packets == 0 || capture.esp4500Packets == 0 {
		t.Fatalf("tagged DPD capture did not traverse UDP500, NAT-T IKE, and UDP-encapsulated ESP: %d/%d/%d",
			capture.udp500Packets, capture.ike4500Packets, capture.esp4500Packets)
	}
	if capture.rawESPPackets != 0 || capture.ipv4Fragments != 0 {
		t.Fatalf("tagged DPD capture used raw ESP or IPv4 fragmentation: raw=%d fragments=%d", capture.rawESPPackets, capture.ipv4Fragments)
	}
	if capture.nattKeepalives < minKeepalives {
		t.Fatalf("tagged DPD capture contains %d bare NAT keepalives, expected at least %d", capture.nattKeepalives, minKeepalives)
	}
	for packetIndex := range capture.ikePackets {
		packet := capture.ikePackets[packetIndex]
		if packet.exchangeType == dpdExchangeInformational &&
			(!packet.natTraversal || packet.nextPayload != dpdPayloadEncrypted || packet.fragment != nil) {
			t.Fatalf(
				"tagged DPD INFORMATIONAL carrier mismatch: pair=%016x/%016x MID=%d flags=%02x NAT-T=%t next=%d fragmented=%t",
				packet.initiatorSPI,
				packet.responderSPI,
				packet.messageID,
				packet.flags,
				packet.natTraversal,
				packet.nextPayload,
				packet.fragment != nil,
			)
		}
	}
}
