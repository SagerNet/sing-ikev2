package test

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
)

type peerChildRekeyScenarioOptions struct {
	nameSuffix           string
	templateName         string
	clientAddress        netip.Addr
	serverAddress        netip.Addr
	expectedEncryption   string
	expectedIntegrity    string
	expectedChildDH      string
	responseLossRecorder *rekeyResponseLossRecorder
	requireRequestRetry  bool
}

type peerIKERekeyScenarioOptions struct {
	nameSuffix           string
	templateName         string
	clientAddress        netip.Addr
	serverAddress        netip.Addr
	expectedEncryption   string
	expectedIntegrity    string
	responseLossRecorder *rekeyResponseLossRecorder
}

type localChildRekeyScenarioOptions struct {
	nameSuffix           string
	templateName         string
	clientAddress        netip.Addr
	serverAddress        netip.Addr
	expectedEncryption   string
	expectedIntegrity    string
	expectedChildDH      string
	responseLossRecorder *rekeyResponseLossRecorder
}

func TestStrongSwanPeerInitiatedChildRekeyResponseLossToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &rekeyResponseLossRecorder{
		targetExchangeType: rekeyExchangeCreateChildSA,
		dropDirection:      rekeyResponseLossOutgoing,
	}
	exerciseStrongSwanPeerChildRekey(t, peerChildRekeyScenarioOptions{
		nameSuffix:           "focused-peer-child-response-loss",
		templateName:         "rekey-client.conf.tmpl",
		clientAddress:        netip.MustParseAddr("10.91.0.2"),
		serverAddress:        netip.MustParseAddr("10.91.0.1"),
		expectedEncryption:   "AES_GCM_16",
		responseLossRecorder: recorder,
		requireRequestRetry:  true,
	})
}

func TestStrongSwanPeerInitiatedIKERekeyCreateResponseLossToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &rekeyResponseLossRecorder{
		targetExchangeType: rekeyExchangeCreateChildSA,
		dropDirection:      rekeyResponseLossOutgoing,
	}
	exerciseStrongSwanPeerIKERekey(t, peerIKERekeyScenarioOptions{
		nameSuffix:           "focused-peer-ike-create-response-loss",
		templateName:         "rekey-client.conf.tmpl",
		clientAddress:        netip.MustParseAddr("10.96.0.2"),
		serverAddress:        netip.MustParseAddr("10.96.0.1"),
		expectedEncryption:   "AES_GCM_16",
		responseLossRecorder: recorder,
	})
}

func TestStrongSwanPeerInitiatedIKERekeyDeleteResponseLossToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &rekeyResponseLossRecorder{
		targetExchangeType: rekeyExchangeInformational,
		dropDirection:      rekeyResponseLossOutgoing,
	}
	exerciseStrongSwanPeerIKERekey(t, peerIKERekeyScenarioOptions{
		nameSuffix:           "focused-peer-ike-delete-response-loss",
		templateName:         "rekey-client.conf.tmpl",
		clientAddress:        netip.MustParseAddr("10.97.0.2"),
		serverAddress:        netip.MustParseAddr("10.97.0.1"),
		expectedEncryption:   "AES_GCM_16",
		responseLossRecorder: recorder,
	})
}

func TestStrongSwanPeerInitiatedIKERekeyCBCHMACSHA256ToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	exerciseStrongSwanPeerIKERekey(t, peerIKERekeyScenarioOptions{
		nameSuffix:         "focused-peer-ike-cbc",
		templateName:       "rekey-ike-cbc-client.conf.tmpl",
		clientAddress:      netip.MustParseAddr("10.98.0.2"),
		serverAddress:      netip.MustParseAddr("10.98.0.1"),
		expectedEncryption: "AES_CBC",
		expectedIntegrity:  "HMAC_SHA2_256_128",
	})
}

func TestStrongSwanClientInitiatedChildAndIKERekeyToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParseAddr("10.88.0.2")
	serverAddress := netip.MustParseAddr("10.88.0.1")
	serverContext, cancelServer := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Context:          serverContext,
		LocalID:          "server.test",
		Certificate:      testPKI.serverCertificateChainPEM,
		Key:              testPKI.serverPrivateKeyPEM,
		ClientCA:         testPKI.rootCertificatePEM,
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		Logger:           newTestLogger(t, "server"),
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create rekey IKEv2 server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close rekey IKEv2 server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start rekey IKEv2 server: %v", startError)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "client-initiated-rekey",
		TemplateName: "rekey-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: serverAddress.String() + "/32",
		},
		PKI: &testPKI,
	})
	strongSwanClient.initiate(t)
	sessionAddress := establishRekeyTraffic(t, serverContext, server, strongSwanClient, clientAddress, serverAddress)
	pump := startRekeyTrafficPump(t, serverContext, server, sessionAddress, clientAddress, serverAddress)

	initialSnapshot := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(rekeySASnapshot) bool { return true }).snapshot
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, initialSnapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, clientAddress, serverAddress, 0x8800)

	exerciseStrongSwanRekeyWithTraffic(t, pump, strongSwanClient, clientAddress, serverAddress, "--child", strongSwanConnection, 0x8810)
	childSnapshot := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == initialSnapshot.ike && snapshot.child != initialSnapshot.child
	}).snapshot
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, childSnapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, clientAddress, serverAddress, 0x8820)

	exerciseStrongSwanRekeyWithTraffic(t, pump, strongSwanClient, clientAddress, serverAddress, "--ike", "interop-client", 0x8830)
	ikeSnapshot := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike != childSnapshot.ike && snapshot.child == childSnapshot.child
	}).snapshot
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, ikeSnapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, clientAddress, serverAddress, 0x8840)

	exerciseStrongSwanRekeyWithTraffic(t, pump, strongSwanClient, clientAddress, serverAddress, "--child", strongSwanConnection, 0x8850)
	probeSnapshot := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == ikeSnapshot.ike && snapshot.child != ikeSnapshot.child
	}).snapshot
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, probeSnapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, clientAddress, serverAddress, 0x8860)
	pump.assertHealthy(t)

	capturePath := strongSwanClient.stopCapture(t)
	capture, captureError := readRekeyOuterCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read rekey outer capture: %v", captureError)
	}
	assertRekeyOuterEvidence(t, capture, initialSnapshot, childSnapshot, ikeSnapshot, probeSnapshot)
}

func TestGoInitiatedChildRekeyPFSAtESPSequenceMargin(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	exerciseGoInitiatedChildRekey(t, localChildRekeyScenarioOptions{
		nameSuffix:         "go-initiated-sequence-pfs",
		templateName:       "rekey-pfs-client.conf.tmpl",
		clientAddress:      netip.MustParseAddr("10.100.0.2"),
		serverAddress:      netip.MustParseAddr("10.100.0.1"),
		expectedEncryption: "AES_GCM_16",
		expectedChildDH:    "MODP_2048",
	})
}

func TestGoInitiatedChildRekeyCreateResponseLossAtESPSequenceMargin(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &rekeyResponseLossRecorder{
		targetExchangeType: rekeyExchangeCreateChildSA,
		targetMessageIDSet: true,
		dropDirection:      rekeyResponseLossIncoming,
	}
	exerciseGoInitiatedChildRekey(t, localChildRekeyScenarioOptions{
		nameSuffix:           "go-initiated-sequence-create-response-loss",
		templateName:         "rekey-client.conf.tmpl",
		clientAddress:        netip.MustParseAddr("10.101.0.2"),
		serverAddress:        netip.MustParseAddr("10.101.0.1"),
		expectedEncryption:   "AES_GCM_16",
		responseLossRecorder: recorder,
	})
}

func TestGoInitiatedChildRekeyDeleteResponseLossAtESPSequenceMargin(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &rekeyResponseLossRecorder{
		targetExchangeType: rekeyExchangeInformational,
		targetMessageID:    1,
		targetMessageIDSet: true,
		dropDirection:      rekeyResponseLossIncoming,
	}
	exerciseGoInitiatedChildRekey(t, localChildRekeyScenarioOptions{
		nameSuffix:           "go-initiated-sequence-delete-response-loss",
		templateName:         "rekey-client.conf.tmpl",
		clientAddress:        netip.MustParseAddr("10.102.0.2"),
		serverAddress:        netip.MustParseAddr("10.102.0.1"),
		expectedEncryption:   "AES_GCM_16",
		responseLossRecorder: recorder,
	})
}

func exerciseGoInitiatedChildRekey(t *testing.T, options localChildRekeyScenarioOptions) {
	t.Helper()
	environment := startFocusedRekeyEnvironment(
		t,
		options.nameSuffix,
		options.templateName,
		options.clientAddress,
		options.serverAddress,
		options.responseLossRecorder,
		ikev2.TimingOptions{},
	)
	strongSwanClient := environment.client
	pump := environment.pump
	initialEvidence := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(rekeySASnapshot) bool { return true })
	assertRekeyRawChildAlgorithm(t, initialEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	if options.expectedChildDH != "" {
		assertRekeyRawChildDH(t, initialEvidence.raw, "")
	}
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, initialEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9900)

	triggerEvidence := initialEvidence
	if options.expectedChildDH != "" {
		peerLogBefore := readRekeyStrongSwanLog(t, strongSwanClient)
		exerciseStrongSwanRekeyWithTraffic(
			t,
			pump,
			strongSwanClient,
			options.clientAddress,
			options.serverAddress,
			"--child",
			strongSwanConnection,
			0x9910,
		)
		peerLogAfter := readRekeyStrongSwanLog(t, strongSwanClient)
		peerLogIncrement := rekeyStrongSwanLogIncrement(t, peerLogBefore, peerLogAfter)
		triggerEvidence = waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
			return snapshot.ike == initialEvidence.snapshot.ike && snapshot.child != initialEvidence.snapshot.child
		})
		assertRekeyRawChildAlgorithm(t, triggerEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
		assertRekeyRawChildDH(t, triggerEvidence.raw, options.expectedChildDH)
		assertRekeyPFSLog(t, peerLogIncrement, options.expectedChildDH)
		waitForRekeyXFRMStateEvidence(t, strongSwanClient, triggerEvidence.snapshot.child)
		exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9920)
	}

	localLogBefore := ""
	if options.expectedChildDH != "" {
		localLogBefore = readRekeyStrongSwanLog(t, strongSwanClient)
	}
	const sequenceMargin = uint32(1 << 19)
	targetSequence := ^uint32(0) - sequenceMargin
	outboundState := loadStrongSwanOutboundXFRMState(t, strongSwanClient, triggerEvidence.snapshot.child.outbound)
	replaceStrongSwanXFRMSequence(t, strongSwanClient, &outboundState, targetSequence)
	exerciseQueuedRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9930, 60)
	if options.responseLossRecorder != nil {
		waitForLocalRekeyResponseLossCompletion(t, options.responseLossRecorder)
	}
	finalEvidence := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == triggerEvidence.snapshot.ike && snapshot.child != triggerEvidence.snapshot.child
	})
	assertRekeyRawChildAlgorithm(t, finalEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	if options.expectedChildDH != "" {
		assertRekeyRawChildDH(t, finalEvidence.raw, options.expectedChildDH)
		localLogAfter := readRekeyStrongSwanLog(t, strongSwanClient)
		localLogIncrement := rekeyStrongSwanLogIncrement(t, localLogBefore, localLogAfter)
		assertGoInitiatedRekeyPFSLog(t, localLogIncrement, options.expectedChildDH)
	}
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, finalEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9940)
	pump.assertHealthy(t)

	capturePath := strongSwanClient.stopCapture(t)
	capture, captureError := readRekeyOuterCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read locally initiated rekey outer capture: %v", captureError)
	}
	retryExchangeType := uint8(0)
	if options.responseLossRecorder != nil {
		retryExchangeType = options.responseLossRecorder.targetExchangeType
	}
	expectedPeerCreateCount := 0
	if options.expectedChildDH != "" {
		expectedPeerCreateCount = 1
	}
	assertGoInitiatedRekeyOuterEvidence(
		t,
		capture,
		triggerEvidence.snapshot,
		finalEvidence.snapshot,
		targetSequence,
		retryExchangeType,
		expectedPeerCreateCount,
	)
	if options.responseLossRecorder != nil {
		assertLocalRekeyRequestAfterResponseLoss(
			t,
			options.responseLossRecorder.snapshot(),
			options.responseLossRecorder.targetExchangeType,
		)
	}
}

func exerciseStrongSwanPeerChildRekey(t *testing.T, options peerChildRekeyScenarioOptions) {
	t.Helper()
	environment := startFocusedRekeyEnvironment(
		t,
		options.nameSuffix,
		options.templateName,
		options.clientAddress,
		options.serverAddress,
		options.responseLossRecorder,
		ikev2.TimingOptions{},
	)
	strongSwanClient := environment.client
	pump := environment.pump

	initialEvidence := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(rekeySASnapshot) bool { return true })
	assertRekeyRawChildAlgorithm(t, initialEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	if options.expectedChildDH != "" {
		assertRekeyRawChildDH(t, initialEvidence.raw, "")
	}
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, initialEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9000)

	var strongSwanLogBefore string
	if options.expectedChildDH != "" {
		strongSwanLogBefore = readRekeyStrongSwanLog(t, strongSwanClient)
	}
	exerciseStrongSwanRekeyWithTraffic(
		t,
		pump,
		strongSwanClient,
		options.clientAddress,
		options.serverAddress,
		"--child",
		strongSwanConnection,
		0x9010,
	)
	var rekeyLogIncrement string
	if options.expectedChildDH != "" {
		strongSwanLogAfter := readRekeyStrongSwanLog(t, strongSwanClient)
		rekeyLogIncrement = rekeyStrongSwanLogIncrement(t, strongSwanLogBefore, strongSwanLogAfter)
	}
	finalEvidence := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == initialEvidence.snapshot.ike && snapshot.child != initialEvidence.snapshot.child
	})
	assertRekeyRawChildAlgorithm(t, finalEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	if options.expectedChildDH != "" {
		assertRekeyRawChildDH(t, finalEvidence.raw, options.expectedChildDH)
		assertRekeyPFSLog(t, rekeyLogIncrement, options.expectedChildDH)
	}
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, finalEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9020)
	pump.assertHealthy(t)

	capturePath := strongSwanClient.stopCapture(t)
	capture, captureError := readRekeyOuterCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read focused peer Child rekey capture: %v", captureError)
	}
	assertFocusedPeerChildRekeyOuterEvidence(
		t,
		capture,
		initialEvidence.snapshot,
		finalEvidence.snapshot,
		options.requireRequestRetry,
	)
	if options.responseLossRecorder != nil {
		assertRekeyCachedResponseAfterLoss(
			t,
			options.responseLossRecorder.snapshot(),
			options.responseLossRecorder.targetExchangeType,
		)
	}
}

func exerciseStrongSwanPeerIKERekey(t *testing.T, options peerIKERekeyScenarioOptions) {
	t.Helper()
	environment := startFocusedRekeyEnvironment(
		t,
		options.nameSuffix,
		options.templateName,
		options.clientAddress,
		options.serverAddress,
		options.responseLossRecorder,
		ikev2.TimingOptions{},
	)
	strongSwanClient := environment.client
	pump := environment.pump

	initialEvidence := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(rekeySASnapshot) bool { return true })
	assertRekeyRawIKEAlgorithm(t, initialEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	assertRekeyRawChildEncryption(t, initialEvidence.raw, "AES_GCM_16")
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, initialEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9500)

	exerciseStrongSwanRekeyWithTraffic(
		t,
		pump,
		strongSwanClient,
		options.clientAddress,
		options.serverAddress,
		"--ike",
		"interop-client",
		0x9510,
	)
	ikeEvidence := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike != initialEvidence.snapshot.ike && snapshot.child == initialEvidence.snapshot.child
	})
	assertRekeyRawIKEAlgorithm(t, ikeEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	assertRekeyRawChildEncryption(t, ikeEvidence.raw, "AES_GCM_16")
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, initialEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9520)

	exerciseStrongSwanRekeyWithTraffic(
		t,
		pump,
		strongSwanClient,
		options.clientAddress,
		options.serverAddress,
		"--child",
		strongSwanConnection,
		0x9530,
	)
	probeEvidence := waitForSingleRekeySASnapshotEvidence(t, strongSwanClient, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == ikeEvidence.snapshot.ike && snapshot.child != ikeEvidence.snapshot.child
	})
	assertRekeyRawIKEAlgorithm(t, probeEvidence.raw, options.expectedEncryption, options.expectedIntegrity)
	assertRekeyRawChildEncryption(t, probeEvidence.raw, "AES_GCM_16")
	waitForRekeyXFRMStateEvidence(t, strongSwanClient, probeEvidence.snapshot.child)
	exerciseStableRekeyTraffic(t, pump, strongSwanClient, options.clientAddress, options.serverAddress, 0x9540)
	pump.assertHealthy(t)

	capturePath := strongSwanClient.stopCapture(t)
	capture, captureError := readRekeyOuterCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read focused peer IKE rekey capture: %v", captureError)
	}
	retryExchangeType := uint8(0)
	if options.responseLossRecorder != nil {
		retryExchangeType = options.responseLossRecorder.targetExchangeType
	}
	assertFocusedPeerIKERekeyOuterEvidence(
		t,
		capture,
		initialEvidence.snapshot,
		ikeEvidence.snapshot,
		probeEvidence.snapshot,
		retryExchangeType,
	)
	if options.responseLossRecorder != nil {
		assertRekeyCachedResponseAfterLoss(
			t,
			options.responseLossRecorder.snapshot(),
			options.responseLossRecorder.targetExchangeType,
		)
	}
}

func exerciseQueuedRekeyTraffic(
	t *testing.T,
	pump *rekeyTrafficPump,
	client *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	identifier uint16,
	count int,
) {
	t.Helper()
	clientPing := startRekeyPingBurst(t, client, clientAddress, serverAddress, count)
	for sequence := uint16(1); sequence <= uint16(count); sequence++ {
		pump.exchangeServerEcho(t, identifier, sequence)
		time.Sleep(15 * time.Millisecond)
	}
	clientPing.wait(t)
	pump.assertHealthy(t)
}

func assertRekeyRawChildDH(t *testing.T, output string, expected string) {
	t.Helper()
	dhValues := rekeyRawFieldValues(output, "dh-group")
	if len(dhValues) == 0 {
		t.Fatal("raw strongSwan SA does not report the IKE DH group")
	}
	if expected == "" {
		if len(dhValues) != 1 {
			t.Fatalf("initial IKE_AUTH Child unexpectedly retained a DH transform: %v", dhValues)
		}
		return
	}
	if len(dhValues) != 2 || dhValues[len(dhValues)-1] != expected {
		t.Fatalf("rekeyed raw strongSwan Child DH is not %s: %v", expected, dhValues)
	}
}

func assertRekeyPFSLog(t *testing.T, output string, expectedDH string) {
	t.Helper()
	requestWithKE := false
	selectedPFSProposal := false
	for line := range strings.Lines(output) {
		if strings.Contains(line, "generating CREATE_CHILD_SA request") && rekeyLogPayloadHasToken(line, "KE") {
			requestWithKE = true
		}
		if strings.Contains(line, "selected proposal: ESP:") && strings.Contains(line, "/"+expectedDH) {
			selectedPFSProposal = true
		}
	}
	if !requestWithKE {
		t.Fatal("strongSwan rekey log does not prove a CREATE_CHILD_SA request with a KE payload")
	}
	if !selectedPFSProposal {
		t.Fatalf("strongSwan rekey log does not prove the negotiated %s Child proposal", expectedDH)
	}
}

func assertGoInitiatedRekeyPFSLog(t *testing.T, output string, expectedDH string) {
	t.Helper()
	requestWithKE := false
	selectedPFSProposal := false
	for line := range strings.Lines(output) {
		if strings.Contains(line, "parsed CREATE_CHILD_SA request") && rekeyLogPayloadHasToken(line, "KE") {
			requestWithKE = true
		}
		if strings.Contains(line, "selected proposal: ESP:") && strings.Contains(line, "/"+expectedDH) {
			selectedPFSProposal = true
		}
	}
	if !requestWithKE {
		t.Fatal("strongSwan rekey log does not prove a received Go CREATE_CHILD_SA request with a KE payload")
	}
	if !selectedPFSProposal {
		t.Fatalf("strongSwan rekey log does not prove the Go-initiated negotiated %s Child proposal", expectedDH)
	}
}

func rekeyLogPayloadHasToken(line string, expected string) bool {
	payloadStart := strings.LastIndexByte(line, '[')
	payloadEnd := strings.LastIndexByte(line, ']')
	if payloadStart < 0 || payloadEnd <= payloadStart {
		return false
	}
	for token := range strings.FieldsSeq(line[payloadStart+1 : payloadEnd]) {
		if token == expected {
			return true
		}
	}
	return false
}

func loadStrongSwanOutboundXFRMState(t *testing.T, client *strongSwanContainer, outboundSPI uint32) rekeyXFRMState {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	command := exec.CommandContext(ctx, "docker", "exec", client.name, "ip", "-s", "xfrm", "state")
	output, commandError := command.Output()
	cancel()
	if commandError != nil {
		t.Fatalf("read strongSwan XFRM state: %v", commandError)
	}
	states, parseError := parseRekeyXFRMStates(output)
	if parseError != nil {
		t.Fatalf("parse in-memory strongSwan XFRM state: %v", parseError)
	}
	selected := common.Filter(states, func(state rekeyXFRMState) bool {
		return state.spi == outboundSPI
	})
	if len(selected) != 1 {
		t.Fatalf("find one outbound XFRM state for SPI %08x: found %d", outboundSPI, len(selected))
	}
	return selected[0]
}

func replaceStrongSwanXFRMSequence(
	t *testing.T,
	client *strongSwanContainer,
	state *rekeyXFRMState,
	sequence uint32,
) {
	t.Helper()
	if state == nil {
		t.Fatal("outbound XFRM state is nil")
	}
	hasAEAD := state.aeadName != "" && len(state.aeadKey) != 0 && state.aeadICVBits != 0
	hasEncryptionAndIntegrity := state.encryptionName != "" && len(state.encryptionKey) != 0 &&
		state.integrityName != "" && len(state.integrityKey) != 0 && state.integrityTruncation != 0
	if hasAEAD == hasEncryptionAndIntegrity || state.encapType == "" || state.encapSource == 0 || state.encapDest == 0 {
		t.Fatal("outbound XFRM state lacks the in-memory fields required for sequence replacement")
	}
	deleteArguments := []string{
		"state", "delete",
		"src", state.source,
		"dst", state.destination,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%08x", state.spi),
	}
	runXFRMCommand(t, client, deleteArguments)
	addArguments := []string{
		"state", "add",
		"src", state.source,
		"dst", state.destination,
		"proto", "esp",
		"spi", fmt.Sprintf("0x%08x", state.spi),
		"mode", state.mode,
		"reqid", strconv.FormatUint(uint64(state.reqid), 10),
	}
	if hasAEAD {
		encodedKey := "0x" + hex.EncodeToString(state.aeadKey)
		addArguments = append(addArguments, "aead", state.aeadName, encodedKey, strconv.FormatUint(uint64(state.aeadICVBits), 10))
	} else {
		encodedIntegrityKey := "0x" + hex.EncodeToString(state.integrityKey)
		encodedEncryptionKey := "0x" + hex.EncodeToString(state.encryptionKey)
		addArguments = append(
			addArguments,
			"auth-trunc", state.integrityName, encodedIntegrityKey, strconv.FormatUint(uint64(state.integrityTruncation), 10),
			"enc", state.encryptionName, encodedEncryptionKey,
		)
	}
	if state.replayWindow != 0 {
		addArguments = append(addArguments, "replay-window", strconv.FormatUint(uint64(state.replayWindow), 10))
	}
	addArguments = append(addArguments,
		"replay-oseq", strconv.FormatUint(uint64(sequence), 10),
		"encap", state.encapType,
		strconv.FormatUint(uint64(state.encapSource), 10),
		strconv.FormatUint(uint64(state.encapDest), 10),
		state.encapAddress,
	)
	runXFRMCommand(t, client, addArguments)
}

func runXFRMCommand(t *testing.T, client *strongSwanContainer, arguments []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_, err := runDockerCommand(ctx, append([]string{"exec", client.name, "ip", "xfrm"}, arguments...)...)
	cancel()
	if err != nil {
		t.Fatalf("replace XFRM sequence: %v", err)
	}
}

func assertRekeyCachedResponseAfterLoss(t *testing.T, datagrams []rekeyResponseLossDatagram, expectedExchangeType uint8) {
	t.Helper()
	exchangeName := rekeyExchangeTypeName(expectedExchangeType)
	var responseKey rekeyResponseLossKey
	responseKeySet := false
	droppedCount := 0
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if datagram.parsedIKE && datagram.parseError != nil {
			t.Fatalf("parse response-loss PacketConn datagram: %v", datagram.parseError)
		}
		if !datagram.dropped {
			continue
		}
		droppedCount++
		if !datagram.parsedIKE || datagram.direction != rekeyResponseLossOutgoing ||
			datagram.ikePacket.exchangeType != expectedExchangeType ||
			datagram.ikePacket.flags&rekeyFlagResponse == 0 ||
			datagram.ikePacket.flags&rekeyFlagInitiator != 0 {
			t.Fatalf("response-loss PacketConn dropped a datagram other than a Go %s response", exchangeName)
		}
		candidateKey := rekeyResponseLossKeyForIKEPacket(datagram.ikePacket)
		if !responseKeySet {
			responseKey = candidateKey
			responseKeySet = true
		} else if candidateKey != responseKey {
			t.Fatal("response-loss PacketConn dropped more than one logical response")
		}
	}
	if !responseKeySet || droppedCount == 0 {
		t.Fatalf("response-loss PacketConn did not drop a Go %s response", exchangeName)
	}
	requestGroups, requestGroupError := buildRekeyResponseLossGroups(
		datagrams,
		rekeyResponseLossIncoming,
		responseKey,
		false,
	)
	if requestGroupError != nil {
		t.Fatalf("build peer %s request retransmission groups: %v", exchangeName, requestGroupError)
	}
	responseGroups, responseGroupError := buildRekeyResponseLossGroups(
		datagrams,
		rekeyResponseLossOutgoing,
		responseKey,
		true,
	)
	if responseGroupError != nil {
		t.Fatalf("build Go %s response retransmission groups: %v", exchangeName, responseGroupError)
	}
	if len(requestGroups) < 2 {
		t.Fatalf("strongSwan sent %d %s request rounds for MID %d, expected a retransmission", len(requestGroups), exchangeName, responseKey.messageID)
	}
	if len(responseGroups) < 2 {
		t.Fatalf("Go emitted %d %s response rounds for MID %d, expected cached retransmission", len(responseGroups), exchangeName, responseKey.messageID)
	}
	if !sameRekeyResponseLossGroup(requestGroups[0], requestGroups[1]) {
		t.Fatalf("strongSwan %s request changed bytes across same-MID retransmission", exchangeName)
	}
	if !sameRekeyResponseLossGroup(responseGroups[0], responseGroups[1]) {
		t.Fatalf("Go cached %s response group changed bytes across retransmission", exchangeName)
	}
	for packetIndex := range responseGroups[0] {
		if !responseGroups[0][packetIndex].dropped {
			t.Fatalf("first Go %s response group was only partially dropped", exchangeName)
		}
	}
	for groupIndex := 1; groupIndex < len(responseGroups); groupIndex++ {
		for packetIndex := range responseGroups[groupIndex] {
			if responseGroups[groupIndex][packetIndex].dropped {
				t.Fatalf("cached Go %s response round %d was dropped", exchangeName, groupIndex)
			}
		}
	}
}

func assertFocusedPeerIKERekeyOuterEvidence(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	ikeRekeyed rekeySASnapshot,
	childProbe rekeySASnapshot,
	retryExchangeType uint8,
) {
	t.Helper()
	if capture.ipv4Fragments != 0 || capture.rawESP != 0 {
		t.Fatalf("focused peer IKE rekey used IPv4 fragmentation or raw ESP: fragments=%d rawESP=%d", capture.ipv4Fragments, capture.rawESP)
	}
	if initial.ike == ikeRekeyed.ike || initial.child != ikeRekeyed.child {
		t.Fatalf("focused peer IKE rekey changed the wrong SPI pair: initial=%+v rekeyed=%+v", initial, ikeRekeyed)
	}
	if ikeRekeyed.ike != childProbe.ike || ikeRekeyed.child == childProbe.child {
		t.Fatalf("focused new-IKE Child probe changed the wrong SPI pair: IKE=%+v probe=%+v", ikeRekeyed, childProbe)
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build focused peer IKE rekey outer exchanges: %v", exchangeError)
	}
	oldCreates := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	oldInformationals := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	newCreates := rekeyExchangesFor(exchanges, ikeRekeyed.ike, rekeyExchangeCreateChildSA)
	newInformationals := rekeyExchangesFor(exchanges, ikeRekeyed.ike, rekeyExchangeInformational)
	if len(oldCreates) != 1 || len(oldInformationals) != 1 || len(newCreates) != 1 || len(newInformationals) != 1 {
		t.Fatalf(
			"unexpected focused peer IKE rekey exchange counts: old CREATE=%d old INFO=%d new CREATE=%d new INFO=%d",
			len(oldCreates),
			len(oldInformationals),
			len(newCreates),
			len(newInformationals),
		)
	}
	ikeCreate := oldCreates[0]
	oldIKEDelete := oldInformationals[0]
	childCreate := newCreates[0]
	oldChildDelete := newInformationals[0]
	if !(ikeCreate.lastIndex < oldIKEDelete.firstIndex &&
		oldIKEDelete.lastIndex < childCreate.firstIndex &&
		childCreate.lastIndex < oldChildDelete.firstIndex) {
		t.Fatal("focused peer IKE rekey exchanges are not ordered as IKE CREATE, old-IKE DELETE, Child CREATE, old-Child DELETE")
	}
	if oldIKEDelete.key.messageID != ikeCreate.key.messageID+1 {
		t.Fatalf("old IKE SA MIDs are not sequential: CREATE=%d INFO=%d", ikeCreate.key.messageID, oldIKEDelete.key.messageID)
	}
	if childCreate.key.messageID != 0 || oldChildDelete.key.messageID != 1 {
		t.Fatalf("new IKE SA did not restart request MIDs at zero: CREATE=%d INFO=%d", childCreate.key.messageID, oldChildDelete.key.messageID)
	}
	if retryExchangeType == rekeyExchangeCreateChildSA && ikeCreate.requestCount < 2 {
		t.Fatalf("CREATE-response-loss capture has %d old-IKE CREATE requests, expected retransmission", ikeCreate.requestCount)
	}
	if retryExchangeType == rekeyExchangeInformational && oldIKEDelete.requestCount < 2 {
		t.Fatalf("DELETE-response-loss capture has %d old-IKE INFORMATIONAL requests, expected retransmission", oldIKEDelete.requestCount)
	}
	assertRekeyExchangeRoles(t, ikeCreate)
	assertRekeyExchangeRoles(t, oldIKEDelete)
	assertRekeyExchangeRoles(t, childCreate)
	assertRekeyExchangeRoles(t, oldChildDelete)
	initiatorAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	assertRekeyESPRange(t, capture.espPackets, initial.child, initiatorAddress, -1, ikeCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, ikeRekeyed.child, initiatorAddress, oldIKEDelete.lastIndex, childCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, childProbe.child, initiatorAddress, oldChildDelete.lastIndex, int(^uint(0)>>1))
}

func assertFocusedPeerChildRekeyOuterEvidence(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	final rekeySASnapshot,
	requireRequestRetry bool,
) {
	t.Helper()
	if capture.ipv4Fragments != 0 || capture.rawESP != 0 {
		t.Fatalf("focused peer Child rekey used IPv4 fragmentation or raw ESP: fragments=%d rawESP=%d", capture.ipv4Fragments, capture.rawESP)
	}
	if initial.ike != final.ike || initial.child == final.child {
		t.Fatalf("focused peer Child rekey changed the wrong SPI pair: initial=%+v final=%+v", initial, final)
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build focused peer Child rekey outer exchanges: %v", exchangeError)
	}
	creates := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	informationals := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	if len(creates) != 1 || len(informationals) != 1 {
		t.Fatalf("unexpected focused peer Child rekey exchange counts: CREATE=%d INFO=%d", len(creates), len(informationals))
	}
	createExchange := creates[0]
	deleteExchange := informationals[0]
	if createExchange.lastIndex >= deleteExchange.firstIndex {
		t.Fatal("focused peer Child inferred Delete did not follow CREATE_CHILD_SA")
	}
	if deleteExchange.key.messageID != createExchange.key.messageID+1 {
		t.Fatalf("focused peer Child rekey MIDs are not sequential: CREATE=%d INFO=%d", createExchange.key.messageID, deleteExchange.key.messageID)
	}
	if requireRequestRetry && createExchange.requestCount < 2 {
		t.Fatalf("response-loss capture has %d CREATE_CHILD_SA requests, expected same-MID retransmission", createExchange.requestCount)
	}
	assertRekeyExchangeRoles(t, createExchange)
	assertRekeyExchangeRoles(t, deleteExchange)
	initiatorAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	assertRekeyESPRange(t, capture.espPackets, initial.child, initiatorAddress, -1, createExchange.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, final.child, initiatorAddress, deleteExchange.lastIndex, int(^uint(0)>>1))
	earlyIndex := slices.IndexFunc(capture.espPackets, func(packet rekeyOuterESPPacket) bool {
		return packet.spi == final.child.inbound && packet.index < deleteExchange.firstIndex
	})
	if earlyIndex >= 0 {
		t.Fatalf("Go sent ESP on the new Child SA %08x at capture packet %d, before strongSwan requested deletion of the old Child SA at capture packet %d",
			final.child.inbound, capture.espPackets[earlyIndex].index, deleteExchange.firstIndex)
	}
}

func assertRekeyOuterEvidence(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	child rekeySASnapshot,
	ike rekeySASnapshot,
	probe rekeySASnapshot,
) {
	t.Helper()
	if capture.ipv4Fragments != 0 || capture.rawESP != 0 {
		t.Fatalf("rekey capture used IPv4 fragmentation or raw ESP: fragments=%d rawESP=%d", capture.ipv4Fragments, capture.rawESP)
	}
	if initial.ike != child.ike || child.ike == ike.ike || ike.ike != probe.ike {
		t.Fatalf("unexpected IKE SPI transitions: initial=%+v child=%+v ike=%+v probe=%+v", initial.ike, child.ike, ike.ike, probe.ike)
	}
	if initial.child == child.child || child.child != ike.child || ike.child == probe.child {
		t.Fatalf("unexpected Child SPI transitions: initial=%+v child=%+v ike=%+v probe=%+v", initial.child, child.child, ike.child, probe.child)
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build rekey outer exchanges: %v", exchangeError)
	}
	oldCreates := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	newCreates := rekeyExchangesFor(exchanges, ike.ike, rekeyExchangeCreateChildSA)
	oldInformationals := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	newInformationals := rekeyExchangesFor(exchanges, ike.ike, rekeyExchangeInformational)
	if len(oldCreates) != 2 || len(newCreates) != 1 || len(oldInformationals) != 2 || len(newInformationals) != 1 {
		t.Fatalf("unexpected outer rekey exchange counts: old CREATE=%d old INFO=%d new CREATE=%d new INFO=%d", len(oldCreates), len(oldInformationals), len(newCreates), len(newInformationals))
	}
	firstChildCreate := oldCreates[0]
	ikeCreate := oldCreates[1]
	postIKEChildCreate := newCreates[0]
	firstDelete := oldInformationals[0]
	oldIKEDelete := oldInformationals[1]
	postIKEChildDelete := newInformationals[0]
	if !(firstChildCreate.lastIndex < firstDelete.firstIndex &&
		firstDelete.lastIndex < ikeCreate.firstIndex &&
		ikeCreate.lastIndex < oldIKEDelete.firstIndex &&
		oldIKEDelete.lastIndex < postIKEChildCreate.firstIndex &&
		postIKEChildCreate.lastIndex < postIKEChildDelete.firstIndex) {
		t.Fatal("outer rekey exchanges are not ordered as Child CREATE/inferred DELETE, IKE CREATE/inferred DELETE, post-IKE Child CREATE/inferred DELETE")
	}
	if firstDelete.key.messageID != firstChildCreate.key.messageID+1 ||
		ikeCreate.key.messageID != firstDelete.key.messageID+1 ||
		oldIKEDelete.key.messageID != ikeCreate.key.messageID+1 {
		t.Fatalf("old IKE SA message IDs are not sequential across rekeys: %d %d %d %d",
			firstChildCreate.key.messageID, firstDelete.key.messageID, ikeCreate.key.messageID, oldIKEDelete.key.messageID)
	}
	if postIKEChildCreate.key.messageID != 0 || postIKEChildDelete.key.messageID != 1 {
		t.Fatalf("new IKE SA did not restart request message IDs at zero: CREATE=%d INFO=%d", postIKEChildCreate.key.messageID, postIKEChildDelete.key.messageID)
	}
	assertRekeyExchangeRoles(t, firstChildCreate)
	assertRekeyExchangeRoles(t, firstDelete)
	assertRekeyExchangeRoles(t, ikeCreate)
	assertRekeyExchangeRoles(t, oldIKEDelete)
	assertRekeyExchangeRoles(t, postIKEChildCreate)
	assertRekeyExchangeRoles(t, postIKEChildDelete)
	initiatorAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	assertRekeyESPRange(t, capture.espPackets, initial.child, initiatorAddress, -1, firstChildCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, child.child, initiatorAddress, firstDelete.lastIndex, ikeCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, ike.child, initiatorAddress, oldIKEDelete.lastIndex, postIKEChildCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, probe.child, initiatorAddress, postIKEChildDelete.lastIndex, int(^uint(0)>>1))
}

func assertGoInitiatedRekeyOuterEvidence(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	rekeyed rekeySASnapshot,
	targetSequence uint32,
	retryExchangeType uint8,
	expectedPeerCreateCount int,
) {
	t.Helper()
	if capture.ipv4Fragments != 0 || capture.rawESP != 0 {
		t.Fatalf("locally initiated rekey capture used IPv4 fragmentation or raw ESP: fragments=%d rawESP=%d", capture.ipv4Fragments, capture.rawESP)
	}
	if initial.ike != rekeyed.ike || initial.child == rekeyed.child {
		t.Fatalf("locally initiated Child rekey changed the wrong SPI pair: initial=%+v rekeyed=%+v", initial, rekeyed)
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build locally initiated rekey outer exchanges: %v", exchangeError)
	}
	creates := goInitiatedRekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	peerCreates := peerInitiatedRekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	informationals := goInitiatedRekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	if len(creates) != 1 || len(informationals) != 1 {
		t.Fatalf("unexpected locally initiated outer rekey exchange counts: CREATE=%d INFO=%d", len(creates), len(informationals))
	}
	createExchange := creates[0]
	deleteExchange := informationals[0]
	if createExchange.lastIndex >= deleteExchange.firstIndex {
		t.Fatal("locally initiated inferred Child DELETE did not follow CREATE_CHILD_SA")
	}
	if createExchange.key.messageID != 0 || deleteExchange.key.messageID != 1 {
		t.Fatalf("Go responder-originated request message IDs did not start at zero: CREATE=%d INFO=%d", createExchange.key.messageID, deleteExchange.key.messageID)
	}
	if retryExchangeType == rekeyExchangeCreateChildSA && (createExchange.requestCount < 2 || createExchange.responseCount < 2) {
		t.Fatalf(
			"CREATE-response-loss capture did not contain request/response retransmission: requests=%d responses=%d",
			createExchange.requestCount,
			createExchange.responseCount,
		)
	}
	if retryExchangeType == rekeyExchangeInformational && (deleteExchange.requestCount < 2 || deleteExchange.responseCount < 2) {
		t.Fatalf(
			"DELETE-response-loss capture did not contain request/response retransmission: requests=%d responses=%d",
			deleteExchange.requestCount,
			deleteExchange.responseCount,
		)
	}
	assertGoInitiatedRekeyExchangeRoles(t, createExchange)
	assertGoInitiatedRekeyExchangeRoles(t, deleteExchange)
	initiatorAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	highSequenceIndex := -1
	for packetIndex := range capture.espPackets {
		packet := capture.espPackets[packetIndex]
		if packet.spi == initial.child.outbound && packet.source == initiatorAddress && packet.sequence > targetSequence {
			highSequenceIndex = packet.index
			break
		}
	}
	if highSequenceIndex < 0 {
		t.Fatalf("capture did not observe a real strongSwan ESP sequence above the rekey margin on SPI %08x", initial.child.outbound)
	}
	if highSequenceIndex >= createExchange.firstIndex {
		t.Fatalf("Go CREATE_CHILD_SA preceded the high ESP sequence trigger: ESP index=%d CREATE index=%d", highSequenceIndex, createExchange.firstIndex)
	}
	if len(peerCreates) != expectedPeerCreateCount {
		t.Fatalf("unexpected peer-initiated CREATE_CHILD_SA count before local sequence rekey: got=%d expected=%d", len(peerCreates), expectedPeerCreateCount)
	}
	for exchangeIndex := range peerCreates {
		if peerCreates[exchangeIndex].lastIndex >= highSequenceIndex {
			t.Fatalf(
				"peer-initiated CREATE_CHILD_SA was not confined before the high-sequence trigger: exchange-last=%d ESP=%d",
				peerCreates[exchangeIndex].lastIndex,
				highSequenceIndex,
			)
		}
	}
	for packetIndex := range capture.ikePackets {
		packet := capture.ikePackets[packetIndex]
		if packet.index > highSequenceIndex && packet.pair == initial.ike &&
			packet.exchangeType == rekeyExchangeCreateChildSA &&
			packet.flags&rekeyFlagResponse == 0 && packet.flags&rekeyFlagInitiator != 0 {
			t.Fatalf("peer initiated CREATE_CHILD_SA after the high-sequence trigger at capture index %d", packet.index)
		}
	}
	assertRekeyESPRange(t, capture.espPackets, initial.child, initiatorAddress, -1, createExchange.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, rekeyed.child, initiatorAddress, deleteExchange.lastIndex, int(^uint(0)>>1))
}

func goInitiatedRekeyExchangesFor(exchanges []*rekeyOuterExchange, pair rekeyIKEPair, exchangeType uint8) []*rekeyOuterExchange {
	selected := make([]*rekeyOuterExchange, 0, 2)
	for exchangeIndex := range exchanges {
		exchange := exchanges[exchangeIndex]
		if exchange.key.pair == pair && exchange.key.exchangeType == exchangeType &&
			exchange.request.flags&rekeyFlagInitiator == 0 && exchange.request.flags&rekeyFlagResponse == 0 {
			selected = append(selected, exchange)
		}
	}
	return selected
}

func peerInitiatedRekeyExchangesFor(exchanges []*rekeyOuterExchange, pair rekeyIKEPair, exchangeType uint8) []*rekeyOuterExchange {
	selected := make([]*rekeyOuterExchange, 0, 2)
	for exchangeIndex := range exchanges {
		exchange := exchanges[exchangeIndex]
		if exchange.key.pair == pair && exchange.key.exchangeType == exchangeType &&
			exchange.request.flags&rekeyFlagInitiator != 0 && exchange.request.flags&rekeyFlagResponse == 0 {
			selected = append(selected, exchange)
		}
	}
	return selected
}

func assertRekeyExchangeRoles(t *testing.T, exchange *rekeyOuterExchange) {
	t.Helper()
	assertRekeyExchangeNATT(t, exchange)
	if exchange.request.flags&rekeyFlagInitiator == 0 || exchange.request.flags&rekeyFlagResponse != 0 {
		t.Fatalf("rekey request has invalid initiator/response flags: %02x", exchange.request.flags)
	}
	if exchange.response.flags&rekeyFlagInitiator != 0 || exchange.response.flags&rekeyFlagResponse == 0 {
		t.Fatalf("rekey response has invalid initiator/response flags: %02x", exchange.response.flags)
	}
	if exchange.request.source != exchange.response.destination || exchange.request.destination != exchange.response.source {
		t.Fatal("rekey request and response did not reverse outer direction")
	}
}

func assertGoInitiatedRekeyExchangeRoles(t *testing.T, exchange *rekeyOuterExchange) {
	t.Helper()
	assertRekeyExchangeNATT(t, exchange)
	if exchange.request.flags&rekeyFlagInitiator != 0 || exchange.request.flags&rekeyFlagResponse != 0 {
		t.Fatalf("Go-initiated rekey request has invalid initiator/response flags: %02x", exchange.request.flags)
	}
	if exchange.response.flags&rekeyFlagInitiator == 0 || exchange.response.flags&rekeyFlagResponse == 0 {
		t.Fatalf("strongSwan rekey response has invalid initiator/response flags: %02x", exchange.response.flags)
	}
	if exchange.request.source != exchange.response.destination || exchange.request.destination != exchange.response.source {
		t.Fatal("Go-initiated rekey request and response did not reverse outer direction")
	}
}
