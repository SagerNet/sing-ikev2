package test

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
)

const (
	dpdExchangeInformational = 37
	dpdPayloadEncrypted      = 46
	dpdFlagInitiator         = 0x08
	dpdFlagResponse          = 0x20

	dpdLivenessInterval         = 3 * time.Second
	dpdFastRetransmissionWindow = 6200 * time.Millisecond
)

var dpdFastRetransmissionDelays = []time.Duration{
	200 * time.Millisecond,
	400 * time.Millisecond,
	800 * time.Millisecond,
	1600 * time.Millisecond,
	3200 * time.Millisecond,
}

type dpdDatagramDirection uint8

const (
	dpdDatagramIncoming dpdDatagramDirection = iota + 1
	dpdDatagramOutgoing
)

type dpdExchangeKey struct {
	initiatorSPI uint64
	responderSPI uint64
	exchangeType uint8
	messageID    uint32
}

type dpdRecordedDatagram struct {
	packet     []byte
	ikePacket  fragmentationCaptureIKEPacket
	direction  dpdDatagramDirection
	remote     string
	recordedAt time.Time
	parsedIKE  bool
	dropped    bool
	observed   bool
	parseError error
}

type dpdPacketRecorder struct {
	access sync.Mutex

	datagrams []dpdRecordedDatagram

	dropPassiveResponse                bool
	passiveResponseDropped             bool
	passiveResponseKey                 dpdExchangeKey
	passiveRetransmissionObserved      chan struct{}
	passiveRetransmissionSignalEmitted bool

	blackhole                        bool
	observeActive                    bool
	dropFirstActiveResponse          bool
	activeProbeCount                 int
	activeProbeKey                   dpdExchangeKey
	activeProbeKeySet                bool
	activeProbeResponseCount         int
	activeProbeSetObserved           chan struct{}
	activeProbeSetObservationEmitted bool
	activeResponseDroppedObserved    chan struct{}
	activeResponseDropSignalEmitted  bool
	activeResponseDeliveredObserved  chan struct{}
	activeResponseSignalEmitted      bool
}

type dpdPacketConn struct {
	net.PacketConn
	recorder *dpdPacketRecorder
}

type dpdPassiveEvidence struct {
	key                   dpdExchangeKey
	deliveredResponseData []byte
	requestRetransmission time.Duration
}

type dpdActiveEvidence struct {
	key                    dpdExchangeKey
	firstProbeAt           time.Time
	requestData            []byte
	peerResponseData       []byte
	firstProbeAfterSilence time.Duration
}

func (c *dpdPacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	ikePacket, parsedIKE, parseError := parseFragmentationDatagram(packet, true)
	recorded := dpdRecordedDatagram{
		packet:     append([]byte(nil), packet...),
		ikePacket:  ikePacket,
		direction:  dpdDatagramOutgoing,
		remote:     destination.String(),
		recordedAt: time.Now(),
		parsedIKE:  parsedIKE,
		parseError: parseError,
	}
	passiveSignal := false
	c.recorder.access.Lock()
	recorded.observed = c.recorder.observeActive
	if parsedIKE && parseError == nil && isDPDProtectedInformational(ikePacket) {
		exchangeKey := dpdIKEExchangeKey(ikePacket)
		passiveResponse := ikePacket.flags&dpdFlagResponse != 0 && ikePacket.flags&dpdFlagInitiator == 0
		if c.recorder.dropPassiveResponse && passiveResponse && !c.recorder.passiveResponseDropped {
			c.recorder.passiveResponseDropped = true
			c.recorder.passiveResponseKey = exchangeKey
			recorded.dropped = true
		} else if passiveResponse && c.recorder.passiveResponseDropped &&
			exchangeKey == c.recorder.passiveResponseKey && !c.recorder.passiveRetransmissionSignalEmitted {
			c.recorder.passiveRetransmissionSignalEmitted = true
			passiveSignal = true
		}
		activeRequest := ikePacket.flags&(dpdFlagInitiator|dpdFlagResponse) == 0
		if c.recorder.observeActive && activeRequest {
			if !c.recorder.activeProbeKeySet {
				c.recorder.activeProbeKey = exchangeKey
				c.recorder.activeProbeKeySet = true
			}
			if exchangeKey == c.recorder.activeProbeKey {
				c.recorder.activeProbeCount++
			}
		}
	}
	c.recorder.datagrams = append(c.recorder.datagrams, recorded)
	c.recorder.access.Unlock()
	if recorded.dropped {
		return len(packet), nil
	}
	n, writeError := c.PacketConn.WriteTo(packet, destination)
	if passiveSignal && writeError == nil {
		close(c.recorder.passiveRetransmissionObserved)
	}
	return n, writeError
}

func (c *dpdPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	for {
		n, source, readError := c.PacketConn.ReadFrom(packet)
		if readError != nil {
			return n, source, readError
		}
		ikePacket, parsedIKE, parseError := parseFragmentationDatagram(packet[:n], true)
		recorded := dpdRecordedDatagram{
			packet:     append([]byte(nil), packet[:n]...),
			ikePacket:  ikePacket,
			direction:  dpdDatagramIncoming,
			remote:     source.String(),
			recordedAt: time.Now(),
			parsedIKE:  parsedIKE,
			parseError: parseError,
		}
		activeSignal := false
		c.recorder.access.Lock()
		recorded.dropped = c.recorder.blackhole
		recorded.observed = c.recorder.observeActive
		activeResponse := parsedIKE && parseError == nil && isDPDProtectedInformational(ikePacket) &&
			ikePacket.flags&(dpdFlagInitiator|dpdFlagResponse) == dpdFlagInitiator|dpdFlagResponse
		matchingActiveResponse := activeResponse && c.recorder.activeProbeKeySet &&
			dpdIKEExchangeKey(ikePacket) == c.recorder.activeProbeKey
		if matchingActiveResponse && c.recorder.dropFirstActiveResponse &&
			!c.recorder.activeResponseDropSignalEmitted {
			recorded.dropped = true
		}
		if matchingActiveResponse {
			c.recorder.activeProbeResponseCount++
			if recorded.dropped && !c.recorder.activeResponseDropSignalEmitted {
				c.recorder.activeResponseDropSignalEmitted = true
				if c.recorder.activeResponseDroppedObserved != nil {
					close(c.recorder.activeResponseDroppedObserved)
				}
			}
			if !recorded.dropped && !c.recorder.activeResponseSignalEmitted {
				c.recorder.activeResponseSignalEmitted = true
				if c.recorder.activeResponseDeliveredObserved != nil {
					close(c.recorder.activeResponseDeliveredObserved)
				}
			}
		}
		if c.recorder.blackhole && matchingActiveResponse {
			if c.recorder.activeProbeResponseCount == 5 && c.recorder.activeProbeCount >= 5 &&
				!c.recorder.activeProbeSetObservationEmitted {
				c.recorder.activeProbeSetObservationEmitted = true
				activeSignal = true
			}
		}
		c.recorder.datagrams = append(c.recorder.datagrams, recorded)
		c.recorder.access.Unlock()
		if activeSignal {
			close(c.recorder.activeProbeSetObserved)
		}
		if recorded.dropped {
			continue
		}
		return n, source, nil
	}
}

func (c *dpdPacketConn) Upstream() any {
	return c.PacketConn
}

func (r *dpdPacketRecorder) snapshot() []dpdRecordedDatagram {
	r.access.Lock()
	defer r.access.Unlock()
	result := make([]dpdRecordedDatagram, len(r.datagrams))
	copy(result, r.datagrams)
	for datagramIndex := range result {
		result[datagramIndex].packet = append([]byte(nil), result[datagramIndex].packet...)
		result[datagramIndex].ikePacket.raw = append([]byte(nil), result[datagramIndex].ikePacket.raw...)
	}
	return result
}

func (r *dpdPacketRecorder) activateBlackhole() time.Time {
	r.access.Lock()
	recordedAt := time.Now()
	r.blackhole = true
	r.observeActive = true
	r.access.Unlock()
	return recordedAt
}

func (r *dpdPacketRecorder) deactivateBlackhole() {
	r.access.Lock()
	r.blackhole = false
	r.access.Unlock()
}

func (r *dpdPacketRecorder) startObservingActive() {
	r.access.Lock()
	r.observeActive = true
	r.access.Unlock()
}

func TestStrongSwanDPDLivenessCleanupAndLeaseReuse(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	recorder := &dpdPacketRecorder{
		dropPassiveResponse:           true,
		passiveRetransmissionObserved: make(chan struct{}),
		activeProbeSetObserved:        make(chan struct{}),
	}
	transport := listenDPDServerTransport(t, recorder)
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	clientAddress := netip.MustParseAddr("10.91.0.2")
	serverAddress := netip.MustParseAddr("10.91.0.1")
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Logger:  newTestLogger(t, "server"),
		Context: serverContext,
		Timing: ikev2.TimingOptions{
			DPDInterval:          dpdLivenessInterval,
			RetransmissionDelays: dpdFastRetransmissionDelays,
		},
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(strongSwanInteropPSK)},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create DPD IKEv2 server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close DPD IKEv2 server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start DPD IKEv2 server: %v", startError)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "dpd-client",
		TemplateName: "dpd-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: serverAddress.String() + "/32",
			PresharedKey:          strongSwanInteropPSK,
		},
		RetransmitTimeout: time.Second,
	})
	strongSwanClient.initiate(t)
	oldAddress := exerciseDPDInnerTraffic(t, serverContext, server, strongSwanClient, clientAddress, serverAddress, 0x4450)
	passiveTimer := time.NewTimer(20 * time.Second)
	select {
	case <-recorder.passiveRetransmissionObserved:
		passiveTimer.Stop()
	case <-passiveTimer.C:
		t.Fatal("strongSwan did not retransmit its DPD request after the injected response loss")
	case <-serverContext.Done():
		passiveTimer.Stop()
		t.Fatalf("wait for strongSwan DPD retransmission: %v", serverContext.Err())
	}
	passiveEvidence := assertPassiveDPD(t, recorder.snapshot())
	blackholeStarted := recorder.activateBlackhole()
	activeTimer := time.NewTimer(15 * time.Second)
	select {
	case <-recorder.activeProbeSetObserved:
		activeTimer.Stop()
	case <-activeTimer.C:
		t.Fatalf("Go server did not emit five DPD probe transmissions after %v of authenticated silence", dpdLivenessInterval)
	case <-serverContext.Done():
		activeTimer.Stop()
		t.Fatalf("wait for Go DPD probe set: %v", serverContext.Err())
	}
	activeEvidence := assertActiveDPD(t, recorder.snapshot(), blackholeStarted)
	cleanupAt := waitForDPDSessionCleanup(t, server, oldAddress)
	cleanupDelay := cleanupAt.Sub(activeEvidence.firstProbeAt)
	if cleanupDelay < dpdFastRetransmissionWindow-100*time.Millisecond || cleanupDelay > dpdFastRetransmissionWindow+1500*time.Millisecond {
		t.Fatalf("DPD cleanup occurred %v after the first probe, expected about %v", cleanupDelay, dpdFastRetransmissionWindow)
	}
	routeProbe := buildICMPEchoRequest(t, serverAddress, clientAddress, 0x4450, 2, []byte("sing-ikev2-dpd-removed-route"))
	routeRejected, routeError := server.WriteDataPacketsByDestination([][]byte{routeProbe})
	if routeError != nil {
		t.Fatalf("write route probe after DPD cleanup: %v", routeError)
	}
	if len(routeRejected) != 1 || routeRejected[0].Reason != ikev2.PacketRejectNoRoute {
		t.Fatalf("DPD cleanup retained the old route: %+v", routeRejected)
	}
	time.Sleep(250 * time.Millisecond)
	finalDatagrams := recorder.snapshot()
	activeEvidence = assertActiveDPD(t, finalDatagrams, blackholeStarted)
	capturePath := strongSwanClient.stopCapture(t)
	assertDPDCapture(t, capturePath, passiveEvidence, activeEvidence)
	recorder.deactivateBlackhole()
	leaseProofClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "dpd-lease-proof",
		TemplateName: "dpd-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: serverAddress.String() + "/32",
			PresharedKey:          strongSwanInteropPSK,
		},
	})
	leaseProofClient.initiate(t)
	exerciseDPDInnerTraffic(t, serverContext, server, leaseProofClient, clientAddress, serverAddress, 0x4451)
}

func listenDPDServerTransport(t *testing.T, recorder *dpdPacketRecorder) ikev2.ServerTransportOptions {
	t.Helper()
	ikePacketConn, nattPacketConn := listenHostServer(t)
	return ikev2.ServerTransportOptions{
		PacketConns: []ikev2.ServerPacketConn{
			{Conn: ikePacketConn},
			{
				Conn: &dpdPacketConn{
					PacketConn: nattPacketConn,
					recorder:   recorder,
				},
				NATTraversal: true,
			},
		},
	}
}

func exerciseDPDInnerTraffic(
	t *testing.T,
	serverContext context.Context,
	server *ikev2.Server,
	strongSwanClient *strongSwanContainer,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	identifier uint16,
) netip.Addr {
	t.Helper()
	clientPing := strongSwanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read DPD tunnel echo request: %v", readError)
	}
	request, _, _, parseError := parseICMPEchoPacket(dataPacket)
	if parseError != nil {
		t.Fatalf("parse DPD tunnel echo request: %v", parseError)
	}
	if request.reply || request.sourceAddress != clientAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected DPD tunnel echo request: %+v", request)
	}
	reply := buildICMPEchoReply(t, dataPacket)
	writeError := writeServerDataPacket(server, reply)
	if writeError != nil {
		t.Fatalf("write DPD tunnel echo reply: %v", writeError)
	}
	clientPing.wait(t)
	serverRequest := buildICMPEchoRequest(t,
		serverAddress,
		clientAddress,
		identifier,
		1,
		[]byte("sing-ikev2-dpd-server-request"),
	)
	writeError = writeServerDataPacket(server, serverRequest)
	if writeError != nil {
		t.Fatalf("write DPD tunnel server request: %v", writeError)
	}
	readContext, cancelRead = context.WithTimeout(serverContext, 15*time.Second)
	serverReply, readError := readServerDataPacket(readContext, server)
	cancelRead()
	if readError != nil {
		t.Fatalf("read DPD tunnel server reply: %v", readError)
	}
	validationError := validateICMPEchoReply(serverRequest, serverReply)
	if validationError != nil {
		t.Fatalf("validate DPD tunnel server reply: %v", validationError)
	}
	return request.sourceAddress
}

func assertPassiveDPD(t *testing.T, datagrams []dpdRecordedDatagram) dpdPassiveEvidence {
	t.Helper()
	droppedResponses := make([]dpdRecordedDatagram, 0, 1)
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if datagram.parseError != nil {
			t.Fatalf("parse injected DPD datagram: %v", datagram.parseError)
		}
		if datagram.direction == dpdDatagramOutgoing && datagram.parsedIKE &&
			isDPDProtectedInformational(datagram.ikePacket) &&
			datagram.ikePacket.flags&dpdFlagResponse != 0 && datagram.ikePacket.flags&dpdFlagInitiator == 0 && datagram.dropped {
			droppedResponses = append(droppedResponses, datagram)
		}
	}
	if len(droppedResponses) != 1 {
		t.Fatalf("injected DPD transport dropped %d passive responses, expected exactly one", len(droppedResponses))
	}
	key := dpdIKEExchangeKey(droppedResponses[0].ikePacket)
	requests := matchingDPDDatagrams(datagrams, dpdDatagramIncoming, key, dpdFlagInitiator, 0)
	responses := matchingDPDDatagrams(datagrams, dpdDatagramOutgoing, key, dpdFlagResponse, dpdFlagInitiator)
	if len(requests) < 2 {
		t.Fatalf("strongSwan DPD request was recorded %d times, expected an original and retransmission", len(requests))
	}
	if len(responses) < 2 {
		t.Fatalf("Go DPD response was recorded %d times, expected a cached retransmission", len(responses))
	}
	for requestIndex := 1; requestIndex < len(requests); requestIndex++ {
		if !bytes.Equal(requests[0].packet, requests[requestIndex].packet) {
			t.Fatalf("strongSwan DPD request changed across retransmission %d", requestIndex)
		}
	}
	for responseIndex := 1; responseIndex < len(responses); responseIndex++ {
		if !bytes.Equal(responses[0].packet, responses[responseIndex].packet) {
			t.Fatalf("Go cached DPD response changed across retransmission %d", responseIndex)
		}
	}
	if !responses[0].dropped || responses[1].dropped {
		t.Fatalf("unexpected passive DPD response loss sequence: first=%t second=%t", responses[0].dropped, responses[1].dropped)
	}
	requestRetransmission := requests[1].recordedAt.Sub(requests[0].recordedAt)
	if requestRetransmission < 800*time.Millisecond || requestRetransmission > 2*time.Second {
		t.Fatalf("strongSwan retransmitted DPD after %v, expected its approximately 1s retry", requestRetransmission)
	}
	return dpdPassiveEvidence{
		key:                   key,
		deliveredResponseData: append([]byte(nil), responses[1].ikePacket.raw...),
		requestRetransmission: requestRetransmission,
	}
}

func assertActiveDPD(
	t *testing.T,
	datagrams []dpdRecordedDatagram,
	blackholeStarted time.Time,
) dpdActiveEvidence {
	t.Helper()
	requests := make([]dpdRecordedDatagram, 0, 5)
	for datagramIndex := range datagrams {
		datagram := datagrams[datagramIndex]
		if datagram.parseError != nil {
			t.Fatalf("parse injected DPD datagram: %v", datagram.parseError)
		}
		if datagram.direction == dpdDatagramIncoming && !datagram.recordedAt.Before(blackholeStarted) && !datagram.dropped {
			t.Fatal("injected NAT-T blackhole delivered an inbound datagram during active DPD acceptance")
		}
		if datagram.direction == dpdDatagramOutgoing && !datagram.recordedAt.Before(blackholeStarted) &&
			datagram.parsedIKE && isDPDProtectedInformational(datagram.ikePacket) &&
			datagram.ikePacket.flags&(dpdFlagInitiator|dpdFlagResponse) == 0 {
			requests = append(requests, datagram)
		}
	}
	if len(requests) != 5 {
		t.Fatalf("Go emitted %d INFORMATIONAL requests after the blackhole started, expected exactly five DPD probes and no Delete", len(requests))
	}
	key := dpdIKEExchangeKey(requests[0].ikePacket)
	expectedOffsets := []time.Duration{0, 200 * time.Millisecond, 600 * time.Millisecond, 1400 * time.Millisecond, 3000 * time.Millisecond}
	for requestIndex := range requests {
		if dpdIKEExchangeKey(requests[requestIndex].ikePacket) != key {
			t.Fatalf("Go active DPD request changed SPI or message ID at transmission %d", requestIndex)
		}
		if !bytes.Equal(requests[0].packet, requests[requestIndex].packet) {
			t.Fatalf("Go active DPD request changed ciphertext at transmission %d", requestIndex)
		}
		actualOffset := requests[requestIndex].recordedAt.Sub(requests[0].recordedAt)
		offsetError := actualOffset - expectedOffsets[requestIndex]
		if offsetError < 0 {
			offsetError = -offsetError
		}
		if offsetError > 100*time.Millisecond {
			t.Fatalf("Go active DPD transmission %d occurred at %v, expected %v", requestIndex, actualOffset, expectedOffsets[requestIndex])
		}
	}
	firstProbeAfterSilence := requests[0].recordedAt.Sub(blackholeStarted)
	if firstProbeAfterSilence < dpdLivenessInterval-250*time.Millisecond || firstProbeAfterSilence > dpdLivenessInterval+time.Second {
		t.Fatalf("Go started active DPD after %v of silence, expected about %v", firstProbeAfterSilence, dpdLivenessInterval)
	}
	responses := matchingDPDDatagrams(datagrams, dpdDatagramIncoming, key, dpdFlagInitiator|dpdFlagResponse, 0)
	if len(responses) != 5 {
		t.Fatalf("strongSwan generated %d responses to the five Go DPD transmissions", len(responses))
	}
	for responseIndex := range responses {
		if !responses[responseIndex].dropped {
			t.Fatalf("strongSwan DPD response %d escaped the injected inbound blackhole", responseIndex)
		}
		if responseIndex != 0 && !bytes.Equal(responses[0].packet, responses[responseIndex].packet) {
			t.Fatalf("strongSwan cached DPD response changed at retransmission %d", responseIndex)
		}
	}
	return dpdActiveEvidence{
		key:                    key,
		firstProbeAt:           requests[0].recordedAt,
		requestData:            append([]byte(nil), requests[0].ikePacket.raw...),
		peerResponseData:       append([]byte(nil), responses[0].ikePacket.raw...),
		firstProbeAfterSilence: firstProbeAfterSilence,
	}
}

func waitForDPDSessionCleanup(t *testing.T, server *ikev2.Server, clientAddress netip.Addr) time.Time {
	t.Helper()
	deadline := time.Now().Add(12 * time.Second)
	for {
		if !serverRouteExists(server, clientAddress) {
			return time.Now()
		}
		if time.Now().After(deadline) {
			t.Fatalf("DPD session for %s remained registered after the retransmission window", clientAddress)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func assertDPDCapture(
	t *testing.T,
	path string,
	passiveEvidence dpdPassiveEvidence,
	activeEvidence dpdActiveEvidence,
) {
	t.Helper()
	capture, captureError := readFragmentationCapture(path)
	if captureError != nil {
		t.Fatalf("read DPD packet capture: %v", captureError)
	}
	if capture.udp500Packets == 0 || capture.ike4500Packets == 0 || capture.esp4500Packets == 0 {
		t.Fatalf("DPD capture did not traverse IKE, NAT-T, and ESP: UDP500=%d IKE4500=%d ESP4500=%d",
			capture.udp500Packets, capture.ike4500Packets, capture.esp4500Packets)
	}
	if capture.rawESPPackets != 0 {
		t.Fatalf("DPD capture observed %d raw ESP packets", capture.rawESPPackets)
	}
	if capture.ipv4Fragments != 0 {
		t.Fatalf("DPD capture observed %d IPv4 fragments", capture.ipv4Fragments)
	}
	goRequests := make([]fragmentationCaptureIKEPacket, 0, 5)
	goResponses := make([]fragmentationCaptureIKEPacket, 0, 1)
	peerRequests := make([]fragmentationCaptureIKEPacket, 0, 8)
	peerResponses := make([]fragmentationCaptureIKEPacket, 0, 5)
	for packetIndex := range capture.ikePackets {
		packet := capture.ikePackets[packetIndex]
		if packet.exchangeType != dpdExchangeInformational {
			continue
		}
		if !isDPDProtectedInformational(packet) || !packet.natTraversal {
			t.Fatalf("DPD capture contains an unexpected INFORMATIONAL carrier: next-payload=%d NAT-T=%t", packet.nextPayload, packet.natTraversal)
		}
		switch packet.flags & (dpdFlagInitiator | dpdFlagResponse) {
		case 0:
			goRequests = append(goRequests, packet)
		case dpdFlagResponse:
			goResponses = append(goResponses, packet)
		case dpdFlagInitiator:
			peerRequests = append(peerRequests, packet)
		case dpdFlagInitiator | dpdFlagResponse:
			peerResponses = append(peerResponses, packet)
		}
	}
	if len(goRequests) != 5 {
		t.Fatalf("DPD capture contains %d Go INFORMATIONAL requests, expected only the five liveness probes and no DELETE", len(goRequests))
	}
	if len(goResponses) != 1 {
		t.Fatalf("DPD capture contains %d Go INFORMATIONAL responses, expected only the delivered cached peer-DPD response", len(goResponses))
	}
	for requestIndex := range goRequests {
		if dpdIKEExchangeKey(goRequests[requestIndex]) != activeEvidence.key ||
			!bytes.Equal(goRequests[requestIndex].raw, activeEvidence.requestData) {
			t.Fatalf("DPD capture Go request %d is not one of the bitwise-identical active probes", requestIndex)
		}
	}
	if dpdIKEExchangeKey(goResponses[0]) != passiveEvidence.key ||
		!bytes.Equal(goResponses[0].raw, passiveEvidence.deliveredResponseData) {
		t.Fatal("DPD capture did not contain the delivered cached response to strongSwan's peer DPD")
	}
	if len(peerResponses) != 5 {
		t.Fatalf("DPD capture contains %d strongSwan INFORMATIONAL responses, expected one per Go probe", len(peerResponses))
	}
	for responseIndex := range peerResponses {
		if dpdIKEExchangeKey(peerResponses[responseIndex]) != activeEvidence.key ||
			!bytes.Equal(peerResponses[responseIndex].raw, activeEvidence.peerResponseData) {
			t.Fatalf("DPD capture strongSwan response %d is not a cached response to the active probe", responseIndex)
		}
	}
	peerRequestGroups := make(map[dpdExchangeKey][]fragmentationCaptureIKEPacket)
	for requestIndex := range peerRequests {
		requestKey := dpdIKEExchangeKey(peerRequests[requestIndex])
		peerRequestGroups[requestKey] = append(peerRequestGroups[requestKey], peerRequests[requestIndex])
	}
	if len(peerRequestGroups) != 2 {
		t.Fatalf("DPD capture contains %d strongSwan INFORMATIONAL request exchanges, expected the passive proof and one blackholed DPD exchange", len(peerRequestGroups))
	}
	passiveRequests := peerRequestGroups[passiveEvidence.key]
	if len(passiveRequests) < 2 {
		t.Fatalf("DPD capture contains %d passive-proof requests, expected the original and retransmission", len(passiveRequests))
	}
	for requestKey, requestGroup := range peerRequestGroups {
		for requestIndex := 1; requestIndex < len(requestGroup); requestIndex++ {
			if !bytes.Equal(requestGroup[0].raw, requestGroup[requestIndex].raw) {
				t.Fatalf("DPD capture strongSwan request exchange %+v changed at retransmission %d", requestKey, requestIndex)
			}
		}
	}
}

func matchingDPDDatagrams(
	datagrams []dpdRecordedDatagram,
	direction dpdDatagramDirection,
	key dpdExchangeKey,
	requiredFlags uint8,
	forbiddenFlags uint8,
) []dpdRecordedDatagram {
	return common.Filter(datagrams, func(datagram dpdRecordedDatagram) bool {
		return datagram.direction == direction && datagram.parsedIKE && datagram.parseError == nil &&
			isDPDProtectedInformational(datagram.ikePacket) && dpdIKEExchangeKey(datagram.ikePacket) == key &&
			datagram.ikePacket.flags&requiredFlags == requiredFlags && datagram.ikePacket.flags&forbiddenFlags == 0
	})
}

func isDPDProtectedInformational(packet fragmentationCaptureIKEPacket) bool {
	return packet.exchangeType == dpdExchangeInformational && packet.nextPayload == dpdPayloadEncrypted && packet.fragment == nil
}

func dpdIKEExchangeKey(packet fragmentationCaptureIKEPacket) dpdExchangeKey {
	return dpdExchangeKey{
		initiatorSPI: packet.initiatorSPI,
		responderSPI: packet.responderSPI,
		exchangeType: packet.exchangeType,
		messageID:    packet.messageID,
	}
}
