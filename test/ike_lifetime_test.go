package test

import (
	"net/netip"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

type ikeLifetimeResponseLoss uint8

const (
	ikeLifetimeResponseLossNone ikeLifetimeResponseLoss = iota
	ikeLifetimeResponseLossDelete
)

type ikeLifetimeScenarioOptions struct {
	nameSuffix         string
	templateName       string
	clientAddress      netip.Addr
	serverAddress      netip.Addr
	expectedEncryption string
	expectedIntegrity  string
	responseLoss       ikeLifetimeResponseLoss
}

func TestGoInitiatedIKERekeyOldDeleteResponseLossAtSoftLifetime(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	exerciseGoInitiatedIKELifetimeRekey(t, ikeLifetimeScenarioOptions{
		nameSuffix:         "go-ike-soft-lifetime-delete-loss",
		templateName:       "rekey-client.conf.tmpl",
		clientAddress:      netip.MustParseAddr("10.107.0.2"),
		serverAddress:      netip.MustParseAddr("10.107.0.1"),
		expectedEncryption: "AES_GCM_16",
		responseLoss:       ikeLifetimeResponseLossDelete,
	})
}

func exerciseGoInitiatedIKELifetimeRekey(t *testing.T, options ikeLifetimeScenarioOptions) {
	t.Helper()
	var recorder *rekeyResponseLossRecorder
	switch options.responseLoss {
	case ikeLifetimeResponseLossNone:
	case ikeLifetimeResponseLossDelete:
		recorder = &rekeyResponseLossRecorder{
			targetExchangeType: rekeyExchangeInformational,
			targetMessageID:    1,
			targetMessageIDSet: true,
			dropDirection:      rekeyResponseLossIncoming,
		}
	default:
		t.Fatalf("invalid IKE lifetime response-loss scenario: %d", options.responseLoss)
	}
	timing := ikev2.TimingOptions{IKESALifetime: ikev2.LifetimeOptions{Soft: 15 * time.Second, Hard: 2 * time.Minute, MaxJitter: time.Second}}
	if options.responseLoss == ikeLifetimeResponseLossDelete {
		timing.RetransmissionDelays = []time.Duration{500 * time.Millisecond, time.Second, time.Second}
	}
	environment := startFocusedRekeyEnvironment(
		t,
		options.nameSuffix,
		options.templateName,
		options.clientAddress,
		options.serverAddress,
		recorder,
		timing,
		nil,
	)
	initialEvidence := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(rekeySASnapshot) bool { return true })
	assertLifetimeStrongSwanInitiatorRole(t, initialEvidence.raw, true)
	assertRekeyRawIKEAlgorithm(t, initialEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	assertRekeyRawChildEncryption(t, initialEvidence.raw, "AES_GCM_16")
	initialXFRM := waitForRekeyXFRMStateEvidence(t, environment.client, initialEvidence.snapshot.child)
	initialXFRMIdentity := loadLifetimeXFRMStateIdentity(t, environment.client)
	initialPolicy := readLifetimeXFRMPolicy(t, environment.client)

	rekeyedEvidence := waitForLifetimeSASnapshotWithTraffic(
		t,
		environment,
		options.clientAddress,
		options.serverAddress,
		0xa400,
		25*time.Second,
		func(snapshot rekeySASnapshot) bool {
			return snapshot.ike != initialEvidence.snapshot.ike && snapshot.child == initialEvidence.snapshot.child
		},
	)
	assertLifetimeStrongSwanInitiatorRole(t, rekeyedEvidence.raw, false)
	assertRekeyRawIKEAlgorithm(t, rekeyedEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	assertRekeyRawChildEncryption(t, rekeyedEvidence.raw, "AES_GCM_16")
	unchangedXFRM := waitForRekeyXFRMStateEvidence(t, environment.client, initialEvidence.snapshot.child)
	unchangedXFRMIdentity := loadLifetimeXFRMStateIdentity(t, environment.client)
	unchangedPolicy := readLifetimeXFRMPolicy(t, environment.client)
	assertLifetimeXFRMUnchanged(t, initialXFRM, unchangedXFRM, initialPolicy, unchangedPolicy)
	assertLifetimeXFRMStateIdentityUnchanged(t, initialXFRMIdentity, unchangedXFRMIdentity)

	if options.responseLoss == ikeLifetimeResponseLossDelete {
		waitForLifetimeOldDeleteRequest(t, recorder, initialEvidence.snapshot.ike)
		exerciseLifetimeTrafficFor(
			t,
			environment,
			options.clientAddress,
			options.serverAddress,
			0xa410,
			4*time.Second,
		)
		postTimeoutEvidence := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(snapshot rekeySASnapshot) bool {
			return snapshot == rekeyedEvidence.snapshot
		})
		postTimeoutXFRM := waitForRekeyXFRMStateEvidence(t, environment.client, initialEvidence.snapshot.child)
		postTimeoutXFRMIdentity := loadLifetimeXFRMStateIdentity(t, environment.client)
		postTimeoutPolicy := readLifetimeXFRMPolicy(t, environment.client)
		assertLifetimeStrongSwanInitiatorRole(t, postTimeoutEvidence.raw, false)
		assertLifetimeXFRMUnchanged(t, initialXFRM, postTimeoutXFRM, initialPolicy, postTimeoutPolicy)
		assertLifetimeXFRMStateIdentityUnchanged(t, initialXFRMIdentity, postTimeoutXFRMIdentity)
	}

	exerciseStrongSwanRekeyWithTraffic(
		t,
		environment.pump,
		environment.client,
		options.clientAddress,
		options.serverAddress,
		"--child",
		strongSwanConnection,
		0xa420,
	)
	probeEvidence := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == rekeyedEvidence.snapshot.ike && snapshot.child != rekeyedEvidence.snapshot.child
	})
	assertLifetimeStrongSwanInitiatorRole(t, probeEvidence.raw, false)
	assertRekeyRawIKEAlgorithm(t, probeEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	assertRekeyRawChildEncryption(t, probeEvidence.raw, "AES_GCM_16")
	waitForRekeyXFRMStateEvidence(t, environment.client, probeEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, environment.pump, environment.client, options.clientAddress, options.serverAddress, 0xa430)
	environment.pump.assertHealthy(t)

	capturePath := environment.client.stopCapture(t)
	capture, captureError := readRekeyOuterCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read IKE lifetime capture: %v", captureError)
	}
	assertIKELifetimeOuterEvidence(
		t,
		capture,
		initialEvidence.snapshot,
		rekeyedEvidence.snapshot,
		probeEvidence.snapshot,
		options.responseLoss,
	)
	if options.responseLoss == ikeLifetimeResponseLossDelete {
		assertLifetimeDeleteResponseLoss(t, recorder.snapshot(), capture, initialEvidence.snapshot)
	}
}

func waitForLifetimeOldDeleteRequest(
	t *testing.T,
	recorder *rekeyResponseLossRecorder,
	oldIKE rekeyIKEPair,
) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		datagrams := recorder.snapshot()
		for datagramIndex := range datagrams {
			datagram := datagrams[datagramIndex]
			if datagram.parsedIKE && datagram.parseError == nil &&
				datagram.direction == rekeyResponseLossOutgoing &&
				datagram.ikePacket.flags&rekeyFlagResponse == 0 &&
				datagram.ikePacket.flags&rekeyFlagInitiator == 0 &&
				rekeyResponseLossKeyForIKEPacket(datagram.ikePacket) == (rekeyResponseLossKey{
					pair:         oldIKE,
					exchangeType: rekeyExchangeInformational,
					messageID:    1,
				}) {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("Go did not send the old-IKE lifetime Delete request")
}

func assertIKELifetimeOuterEvidence(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	rekeyed rekeySASnapshot,
	probe rekeySASnapshot,
	responseLoss ikeLifetimeResponseLoss,
) {
	t.Helper()
	if capture.ipv4Fragments != 0 || capture.rawESP != 0 {
		t.Fatalf("IKE lifetime rekey used IPv4 fragmentation or raw ESP: fragments=%d rawESP=%d", capture.ipv4Fragments, capture.rawESP)
	}
	if initial.ike == rekeyed.ike || initial.child != rekeyed.child {
		t.Fatalf("IKE lifetime rekey changed the wrong SPI pair: initial=%+v rekeyed=%+v", initial, rekeyed)
	}
	if rekeyed.ike != probe.ike || rekeyed.child == probe.child {
		t.Fatalf("new-IKE Child probe changed the wrong SPI pair: rekeyed=%+v probe=%+v", rekeyed, probe)
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build IKE lifetime outer exchanges: %v", exchangeError)
	}
	peerAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	oldCreates := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	oldInformationals := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	newCreates := rekeyExchangesFor(exchanges, rekeyed.ike, rekeyExchangeCreateChildSA)
	newInformationals := rekeyExchangesFor(exchanges, rekeyed.ike, rekeyExchangeInformational)
	if len(oldCreates) != 1 || len(oldInformationals) != 1 || len(newCreates) != 1 || len(newInformationals) != 1 {
		t.Fatalf(
			"unexpected IKE lifetime exchange counts: old CREATE=%d old INFO=%d new CREATE=%d new INFO=%d",
			len(oldCreates),
			len(oldInformationals),
			len(newCreates),
			len(newInformationals),
		)
	}
	ikeCreate := oldCreates[0]
	oldIKEDelete := oldInformationals[0]
	childProbeCreate := newCreates[0]
	oldChildDelete := newInformationals[0]
	localAddress := ikeCreate.key.requestSource
	if localAddress == peerAddress || ikeCreate.key.requestOriginalInitiator ||
		oldIKEDelete.key.requestSource != localAddress || oldIKEDelete.key.requestOriginalInitiator {
		t.Fatal("peer initiated a CREATE_CHILD_SA on the old IKE SA before the Go lifetime rekey")
	}
	if childProbeCreate.key.requestSource != peerAddress || childProbeCreate.key.requestOriginalInitiator ||
		oldChildDelete.key.requestSource != peerAddress || oldChildDelete.key.requestOriginalInitiator {
		t.Fatal("new-IKE strongSwan Child probe did not use the responder role")
	}
	if !(ikeCreate.lastIndex < oldIKEDelete.firstIndex &&
		oldIKEDelete.lastIndex < childProbeCreate.firstIndex &&
		childProbeCreate.lastIndex < oldChildDelete.firstIndex) {
		t.Fatal("IKE lifetime exchanges are not ordered as IKE CREATE, old-IKE Delete, Child probe CREATE, old-Child Delete")
	}
	if ikeCreate.key.messageID != 0 || oldIKEDelete.key.messageID != 1 {
		t.Fatalf("old IKE local MID space did not start at zero: CREATE=%d INFO=%d", ikeCreate.key.messageID, oldIKEDelete.key.messageID)
	}
	if childProbeCreate.key.messageID != 0 || oldChildDelete.key.messageID != 1 {
		t.Fatalf("new IKE peer MID space did not start at zero: CREATE=%d INFO=%d", childProbeCreate.key.messageID, oldChildDelete.key.messageID)
	}
	expectedCreateRounds := 1
	expectedDeleteRequests := 1
	expectedDeleteResponses := 1
	if responseLoss == ikeLifetimeResponseLossDelete {
		expectedDeleteRequests = 3
	}
	if ikeCreate.requestCount != expectedCreateRounds || ikeCreate.responseCount != expectedCreateRounds ||
		oldIKEDelete.requestCount != expectedDeleteRequests || oldIKEDelete.responseCount != expectedDeleteResponses {
		t.Fatalf(
			"unexpected IKE lifetime retry counts: CREATE=%d/%d expected=%d/%d INFO=%d/%d expected=%d/%d",
			ikeCreate.requestCount,
			ikeCreate.responseCount,
			expectedCreateRounds,
			expectedCreateRounds,
			oldIKEDelete.requestCount,
			oldIKEDelete.responseCount,
			expectedDeleteRequests,
			expectedDeleteResponses,
		)
	}
	if childProbeCreate.requestCount != 1 || childProbeCreate.responseCount != 1 ||
		oldChildDelete.requestCount != 1 || oldChildDelete.responseCount != 1 {
		t.Fatalf(
			"unexpected new-IKE Child probe retry counts: CREATE=%d/%d INFO=%d/%d",
			childProbeCreate.requestCount,
			childProbeCreate.responseCount,
			oldChildDelete.requestCount,
			oldChildDelete.responseCount,
		)
	}
	assertLifetimeExchangeRoles(t, ikeCreate, localAddress, peerAddress, false)
	assertLifetimeExchangeRoles(t, oldIKEDelete, localAddress, peerAddress, false)
	assertLifetimeExchangeRoles(t, childProbeCreate, peerAddress, localAddress, false)
	assertLifetimeExchangeRoles(t, oldChildDelete, peerAddress, localAddress, false)
	assertLifetimeSoftTimerDelay(t, capture, initial.ike, ikeCreate, 13500*time.Millisecond, 15500*time.Millisecond)
	assertRekeyESPRange(t, capture.espPackets, initial.child, peerAddress, -1, ikeCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, rekeyed.child, peerAddress, oldIKEDelete.lastIndex, childProbeCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, probe.child, peerAddress, oldChildDelete.lastIndex, int(^uint(0)>>1))
}

func assertLifetimeDeleteResponseLoss(
	t *testing.T,
	datagrams []rekeyResponseLossDatagram,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
) {
	t.Helper()
	key := rekeyResponseLossKey{pair: initial.ike, exchangeType: rekeyExchangeInformational, messageID: 1}
	requestGroups, requestError := buildRekeyResponseLossGroups(
		datagrams,
		rekeyResponseLossOutgoing,
		key,
		false,
	)
	if requestError != nil {
		t.Fatalf("build old-IKE Delete request groups: %v", requestError)
	}
	responseGroups, responseError := buildRekeyResponseLossGroups(
		datagrams,
		rekeyResponseLossIncoming,
		key,
		true,
	)
	if responseError != nil {
		t.Fatalf("build old-IKE Delete response groups: %v", responseError)
	}
	if len(requestGroups) != 3 || len(responseGroups) != 1 {
		t.Fatalf("old-IKE Delete loss produced request/response rounds %d/%d, expected 3/1", len(requestGroups), len(responseGroups))
	}
	for requestIndex := 1; requestIndex < len(requestGroups); requestIndex++ {
		if !sameRekeyResponseLossGroup(requestGroups[0], requestGroups[requestIndex]) {
			t.Fatalf("old-IKE Delete request changed bytes at retransmission %d", requestIndex)
		}
	}
	for packetIndex := range responseGroups[0] {
		if !responseGroups[0][packetIndex].dropped {
			t.Fatal("old-IKE Delete peer response was not fully dropped")
		}
	}
	if requestGroups[0][len(requestGroups[0])-1].order >= responseGroups[0][0].order ||
		responseGroups[0][len(responseGroups[0])-1].order >= requestGroups[1][0].order {
		t.Fatal("old-IKE Delete loss did not preserve request 0, dropped response 0, request 1 order")
	}
	for requestIndex := 1; requestIndex < len(requestGroups); requestIndex++ {
		previous := requestGroups[requestIndex-1]
		if previous[len(previous)-1].order >= requestGroups[requestIndex][0].order {
			t.Fatalf("old-IKE Delete retransmission %d is out of order", requestIndex)
		}
	}
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if datagram.dropped && (!datagram.parsedIKE || datagram.direction != rekeyResponseLossIncoming ||
			rekeyResponseLossKeyForIKEPacket(datagram.ikePacket) != key ||
			datagram.ikePacket.flags&rekeyFlagResponse == 0 ||
			datagram.ikePacket.flags&rekeyFlagInitiator == 0) {
			t.Fatal("old-IKE Delete recorder dropped a datagram outside the single peer response")
		}
	}
	assertLifetimeDeleteRetransmissionTiming(t, capture, initial)
}

func assertLifetimeDeleteRetransmissionTiming(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
) {
	t.Helper()
	peerAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	requests := make([]rekeyOuterIKEPacket, 0, 3)
	for packetIndex := range capture.ikePackets {
		packet := capture.ikePackets[packetIndex]
		if packet.pair == initial.ike && packet.exchangeType == rekeyExchangeInformational &&
			packet.messageID == 1 && packet.flags&rekeyFlagResponse == 0 &&
			packet.flags&rekeyFlagInitiator == 0 && packet.source != peerAddress {
			requests = append(requests, packet)
		}
	}
	if len(requests) != 3 {
		t.Fatalf("old-IKE Delete capture has %d requests, expected three", len(requests))
	}
	expectedOffsets := []time.Duration{0, 500 * time.Millisecond, 1500 * time.Millisecond}
	tolerances := []time.Duration{50 * time.Millisecond, 300 * time.Millisecond, 450 * time.Millisecond}
	for requestIndex := range requests {
		actualOffset := requests[requestIndex].timestamp.Sub(requests[0].timestamp)
		difference := actualOffset - expectedOffsets[requestIndex]
		if difference < 0 {
			difference = -difference
		}
		if difference > tolerances[requestIndex] {
			t.Fatalf(
				"old-IKE Delete retransmission %d occurred at %v, expected approximately %v",
				requestIndex,
				actualOffset,
				expectedOffsets[requestIndex],
			)
		}
	}
	observationBoundary := requests[0].timestamp.Add(3 * time.Second)
	inboundAfterTimeout := false
	outboundAfterTimeout := false
	for packetIndex := range capture.espPackets {
		packet := capture.espPackets[packetIndex]
		if packet.timestamp.Before(observationBoundary) {
			continue
		}
		switch packet.spi {
		case initial.child.inbound:
			inboundAfterTimeout = packet.destination == peerAddress
		case initial.child.outbound:
			outboundAfterTimeout = packet.source == peerAddress
		}
	}
	if !inboundAfterTimeout || !outboundAfterTimeout {
		t.Fatalf(
			"new IKE session did not carry both ESP directions after the old Delete timeout: inbound=%t outbound=%t",
			inboundAfterTimeout,
			outboundAfterTimeout,
		)
	}
}
