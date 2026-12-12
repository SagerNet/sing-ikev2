package test

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func TestSimultaneousChildRekey(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	exerciseRekeyCollision(t, rekeyCollisionScenarioOptions{
		nameSuffix:      "child-collision",
		clientAddress:   netip.MustParseAddr("10.108.0.2"),
		serverAddress:   netip.MustParseAddr("10.108.0.1"),
		trafficIdentity: 0xa800,
	})
}

func TestSimultaneousIKERekey(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	exerciseRekeyCollision(t, rekeyCollisionScenarioOptions{
		nameSuffix:      "ike-collision",
		clientAddress:   netip.MustParseAddr("10.110.0.2"),
		serverAddress:   netip.MustParseAddr("10.110.0.1"),
		ikeCollision:    true,
		trafficIdentity: 0xaa00,
	})
}

type rekeyCollisionBranch uint8

const (
	rekeyCollisionGoReplacementLoses rekeyCollisionBranch = iota + 1
	rekeyCollisionPeerReplacementLoses
)

const (
	rekeyCollisionServerSoftLifetime = 12 * time.Second
	rekeyCollisionServerHardLifetime = 30 * time.Second
)

type rekeyCollisionBarrier struct {
	access                 sync.Mutex
	packetConn             net.PacketConn
	oldIKE                 rekeyIKEPair
	localOriginalInitiator bool
	armed                  bool
	localRequest           []byte
	localDestination       net.Addr
	localRequestReady      chan struct{}
	peerRequestReady       chan struct{}
	releasePeerRequest     chan struct{}
	abortPeerRequest       chan struct{}
	localReadyOnce         sync.Once
	peerReadyOnce          sync.Once
	releaseOnce            sync.Once
	abortOnce              sync.Once
	localRequestCount      int
	peerRequestCount       int
	localRequestMessage    uint32
	localRequestChanged    bool
}

type rekeyCollisionPacketConn struct {
	net.PacketConn
	barrier      *rekeyCollisionBarrier
	natTraversal bool
}

func (c *rekeyCollisionPacketConn) Upstream() any {
	return c.PacketConn
}

type rekeyCollisionEnvironment struct {
	focusedRekeyEnvironment
	barrier *rekeyCollisionBarrier
}

type rekeyCollisionScenarioOptions struct {
	nameSuffix      string
	clientAddress   netip.Addr
	serverAddress   netip.Addr
	ikeCollision    bool
	postQuantum     bool
	trafficIdentity uint16
}

func newRekeyCollisionBarrier() *rekeyCollisionBarrier {
	return &rekeyCollisionBarrier{
		localRequestReady:  make(chan struct{}),
		peerRequestReady:   make(chan struct{}),
		releasePeerRequest: make(chan struct{}),
		abortPeerRequest:   make(chan struct{}),
	}
}

func (b *rekeyCollisionBarrier) arm(oldIKE rekeyIKEPair) {
	b.access.Lock()
	b.oldIKE = oldIKE
	b.armed = true
	b.access.Unlock()
}

func (b *rekeyCollisionBarrier) matchesRequestLocked(packet fragmentationCaptureIKEPacket, local bool) bool {
	originalInitiator := b.localOriginalInitiator
	if !local {
		originalInitiator = !originalInitiator
	}
	return b.armed && packet.initiatorSPI == b.oldIKE.initiator && packet.responderSPI == b.oldIKE.responder &&
		packet.exchangeType == rekeyExchangeCreateChildSA && packet.flags&rekeyFlagResponse == 0 &&
		(packet.flags&rekeyFlagInitiator != 0) == originalInitiator
}

func (b *rekeyCollisionBarrier) releaseLocalRequest() error {
	b.access.Lock()
	packet := append([]byte(nil), b.localRequest...)
	destination := cloneRekeyCollisionAddress(b.localDestination)
	conn := b.packetConn
	b.armed = false
	b.access.Unlock()
	if len(packet) == 0 || destination == nil || conn == nil {
		return E.New("collision barrier has no saved Go CREATE_CHILD_SA request")
	}
	written, writeError := conn.WriteTo(packet, destination)
	if writeError != nil {
		return E.Cause(writeError, "release saved Go CREATE_CHILD_SA request")
	}
	if written != len(packet) {
		return E.New("release saved Go CREATE_CHILD_SA request: short write ", written, "/", len(packet))
	}
	b.releaseOnce.Do(func() { close(b.releasePeerRequest) })
	return nil
}

func (b *rekeyCollisionBarrier) abort() {
	b.abortOnce.Do(func() { close(b.abortPeerRequest) })
}

func (b *rekeyCollisionBarrier) assertSingleRequests(t *testing.T, expectedLocalMessage uint32) {
	t.Helper()
	b.access.Lock()
	localCount := b.localRequestCount
	peerCount := b.peerRequestCount
	localMessage := b.localRequestMessage
	localChanged := b.localRequestChanged
	b.access.Unlock()
	if localCount < 1 || peerCount != 1 {
		t.Fatalf("collision barrier did not observe both requests: Go=%d strongSwan=%d", localCount, peerCount)
	}
	if localChanged {
		t.Fatal("Go collision request changed bytes before the barrier released it")
	}
	if localMessage != expectedLocalMessage {
		t.Fatalf("Go collision request MID is %d, expected %d", localMessage, expectedLocalMessage)
	}
}

func cloneRekeyCollisionAddress(address net.Addr) net.Addr {
	udpAddress, isUDP := address.(*net.UDPAddr)
	if !isUDP || udpAddress == nil {
		return address
	}
	cloned := *udpAddress
	cloned.IP = append(net.IP(nil), udpAddress.IP...)
	return &cloned
}

func (c *rekeyCollisionPacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	natTraversal := c.natTraversal || M.SocksaddrFromNet(destination).Port == ikev2.NATTPort
	ikePacket, parsedIKE, parseError := parseFragmentationDatagram(packet, natTraversal)
	if parsedIKE && parseError != nil {
		return 0, parseError
	}
	if parsedIKE {
		c.barrier.access.Lock()
		if c.barrier.matchesRequestLocked(ikePacket, true) {
			c.barrier.localRequestCount++
			if c.barrier.localRequestCount == 1 {
				c.barrier.localRequest = append([]byte(nil), packet...)
				c.barrier.localDestination = cloneRekeyCollisionAddress(destination)
				c.barrier.localRequestMessage = ikePacket.messageID
				c.barrier.localReadyOnce.Do(func() { close(c.barrier.localRequestReady) })
			} else if !bytes.Equal(c.barrier.localRequest, packet) {
				c.barrier.localRequestChanged = true
			}
			c.barrier.access.Unlock()
			return len(packet), nil
		}
		c.barrier.access.Unlock()
	}
	return c.PacketConn.WriteTo(packet, destination)
}

func (c *rekeyCollisionPacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	n, source, readError := c.PacketConn.ReadFrom(packet)
	if readError != nil {
		return n, source, readError
	}
	natTraversal := c.natTraversal || M.SocksaddrFromNet(source).Port == ikev2.NATTPort
	ikePacket, parsedIKE, parseError := parseFragmentationDatagram(packet[:n], natTraversal)
	if parsedIKE && parseError != nil {
		return 0, nil, parseError
	}
	if !parsedIKE {
		return n, source, nil
	}
	c.barrier.access.Lock()
	matches := c.barrier.matchesRequestLocked(ikePacket, false)
	if matches {
		c.barrier.peerRequestCount++
		if c.barrier.peerRequestCount == 1 {
			c.barrier.peerReadyOnce.Do(func() { close(c.barrier.peerRequestReady) })
		}
	}
	c.barrier.access.Unlock()
	if !matches {
		return n, source, nil
	}
	select {
	case <-c.barrier.releasePeerRequest:
		return n, source, nil
	case <-c.barrier.abortPeerRequest:
		return 0, nil, net.ErrClosed
	}
}

func (c *rekeyCollisionPacketConn) Close() error {
	c.barrier.access.Lock()
	current := c.barrier.packetConn == c.PacketConn
	c.barrier.access.Unlock()
	if current {
		c.barrier.abort()
	}
	return c.PacketConn.Close()
}

func listenRekeyCollisionServerTransport(
	t *testing.T,
	barrier *rekeyCollisionBarrier,
) ikev2.ServerTransportOptions {
	t.Helper()
	ikePacketConn, nattPacketConn := listenHostServer(t)
	t.Cleanup(barrier.abort)
	barrier.access.Lock()
	barrier.packetConn = nattPacketConn
	barrier.access.Unlock()
	return ikev2.ServerTransportOptions{
		PacketConns: []ikev2.ServerPacketConn{
			{Conn: ikePacketConn},
			{
				Conn: &rekeyCollisionPacketConn{
					PacketConn:   nattPacketConn,
					barrier:      barrier,
					natTraversal: true,
				},
				NATTraversal: true,
			},
		},
	}
}

func startRekeyCollisionEnvironment(
	t *testing.T,
	options rekeyCollisionScenarioOptions,
) rekeyCollisionEnvironment {
	t.Helper()
	barrier := newRekeyCollisionBarrier()
	transport := listenRekeyCollisionServerTransport(t, barrier)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	serverContext, cancelServer := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancelServer)
	var serverOptions ikev2.TimingOptions
	if options.ikeCollision {
		serverOptions.IKESALifetime = ikev2.LifetimeOptions{Soft: rekeyCollisionServerSoftLifetime, Hard: rekeyCollisionServerHardLifetime}
	}
	server, serverError := ikev2.NewServer(ikev2.ServerOptions{
		Context:          serverContext,
		Timing:           serverOptions,
		LocalID:          "server.test",
		Certificate:      testPKI.serverCertificateChainPEM,
		Key:              testPKI.serverPrivateKeyPEM,
		Authentication:   ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		AddressPools:     []netip.Prefix{netip.PrefixFrom(options.clientAddress, 32)},
		Routes:           []netip.Prefix{netip.PrefixFrom(options.serverAddress, 32)},
		Logger:           newTestLogger(t, "server"),
		NewOutboundQueue: newTestOutboundQueue,
	})
	if serverError != nil {
		t.Fatalf("create rekey collision server: %v", serverError)
	}
	t.Cleanup(func() {
		closeError := server.Close()
		if closeError != nil {
			t.Errorf("close rekey collision server: %v", closeError)
		}
	})
	startError := server.Start(transport)
	if startError != nil {
		t.Fatalf("start rekey collision server: %v", startError)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   options.nameSuffix,
		TemplateName: "rekey-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: options.serverAddress.String() + "/32",
		},
		PKI: &testPKI,
	})
	strongSwanClient.initiate(t)
	sessionAddress := establishRekeyTraffic(
		t,
		serverContext,
		server,
		strongSwanClient,
		options.clientAddress,
		options.serverAddress,
	)
	pump := startRekeyTrafficPump(
		t,
		serverContext,
		server,
		sessionAddress,
		options.clientAddress,
		options.serverAddress,
	)
	return rekeyCollisionEnvironment{
		focusedRekeyEnvironment: focusedRekeyEnvironment{
			server:        server,
			client:        strongSwanClient,
			pump:          pump,
			clientAddress: sessionAddress,
		},
		barrier: barrier,
	}
}

func exerciseRekeyCollision(t *testing.T, options rekeyCollisionScenarioOptions) {
	t.Helper()
	environment := startRekeyCollisionEnvironment(t, options)
	initial := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(rekeySASnapshot) bool { return true })
	assertRekeyRawIKEAlgorithm(t, initial.raw, "AES_GCM_16", "")
	assertRekeyRawChildAlgorithm(t, initial.raw, "AES_GCM_16", "")
	waitForRekeyXFRMStateEvidence(t, environment.client, initial.snapshot.child)
	exerciseStableRekeyTraffic(
		t,
		environment.pump,
		environment.client,
		options.clientAddress,
		options.serverAddress,
		options.trafficIdentity,
	)
	logBefore := readRekeyStrongSwanLog(t, environment.client)
	environment.barrier.arm(initial.snapshot.ike)
	if !options.ikeCollision {
		outboundState := loadStrongSwanOutboundXFRMState(t, environment.client, initial.snapshot.child.outbound)
		replaceStrongSwanXFRMSequence(t, environment.client, &outboundState, ^uint32(0)-1<<19)
		environment.pump.exchangeServerEcho(t, options.trafficIdentity+5, 1)
	}
	waitForLocalCollisionRequest(t, environment.barrier)
	peerSelector := "--child"
	peerName := strongSwanConnection
	if options.ikeCollision {
		peerSelector = "--ike"
		peerName = "interop-client"
	}
	peerRekey := startStrongSwanRekey(t, environment.client, peerSelector, peerName)
	waitForPeerCollisionRequest(t, environment.barrier)
	releaseError := environment.barrier.releaseLocalRequest()
	if releaseError != nil {
		t.Fatalf("release collision barrier: %v", releaseError)
	}
	collisionPing := startRekeyPingBurst(t, environment.client, options.clientAddress, options.serverAddress, 60)
	for sequence := uint16(1); sequence <= 60; sequence++ {
		environment.pump.exchangeServerEcho(t, options.trafficIdentity+1, sequence)
		time.Sleep(15 * time.Millisecond)
	}
	peerRekey.wait(t)
	collisionPing.wait(t)
	environment.barrier.assertSingleRequests(t, 0)
	converged := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(snapshot rekeySASnapshot) bool {
		if options.ikeCollision {
			return snapshot.ike != initial.snapshot.ike && snapshot.child == initial.snapshot.child
		}
		return snapshot.ike == initial.snapshot.ike && snapshot.child != initial.snapshot.child
	})
	branch := assertRekeyCollisionStrongSwanLog(t, rekeyStrongSwanLogIncrement(t, logBefore, readRekeyStrongSwanLog(t, environment.client)), options)
	waitForRekeyXFRMStateEvidence(t, environment.client, converged.snapshot.child)
	exerciseStableRekeyTraffic(
		t,
		environment.pump,
		environment.client,
		options.clientAddress,
		options.serverAddress,
		options.trafficIdentity+2,
	)
	exerciseStrongSwanRekeyWithTraffic(
		t,
		environment.pump,
		environment.client,
		options.clientAddress,
		options.serverAddress,
		"--child",
		strongSwanConnection,
		options.trafficIdentity+3,
	)
	probe := waitForSingleRekeySASnapshotEvidence(t, environment.client, func(snapshot rekeySASnapshot) bool {
		return snapshot.ike == converged.snapshot.ike && snapshot.child != converged.snapshot.child
	})
	waitForRekeyXFRMStateEvidence(t, environment.client, probe.snapshot.child)
	exerciseStableRekeyTraffic(
		t,
		environment.pump,
		environment.client,
		options.clientAddress,
		options.serverAddress,
		options.trafficIdentity+4,
	)
	environment.pump.assertHealthy(t)
	capturePath := environment.client.stopCapture(t)
	capture, captureError := readRekeyOuterCapture(capturePath)
	if captureError != nil {
		t.Fatalf("read rekey collision capture: %v", captureError)
	}
	if options.ikeCollision {
		assertIKERekeyCollisionOuterEvidence(t, capture, initial.snapshot, converged.snapshot, probe.snapshot, branch)
	} else {
		assertChildRekeyCollisionOuterEvidence(t, capture, initial.snapshot, converged.snapshot, probe.snapshot)
	}
}

func waitForLocalCollisionRequest(t *testing.T, barrier *rekeyCollisionBarrier) {
	t.Helper()
	timer := time.NewTimer(rekeyCollisionServerSoftLifetime + 2*time.Second)
	defer timer.Stop()
	select {
	case <-barrier.localRequestReady:
	case <-timer.C:
		t.Fatal("server did not initiate the collision rekey at its soft lifetime")
	}
}

func waitForPeerCollisionRequest(t *testing.T, barrier *rekeyCollisionBarrier) {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-barrier.peerRequestReady:
	case <-timer.C:
		t.Fatal("time out waiting for strongSwan collision CREATE_CHILD_SA request")
	}
}

func assertRekeyCollisionStrongSwanLog(
	t *testing.T,
	logIncrement string,
	options rekeyCollisionScenarioOptions,
) rekeyCollisionBranch {
	t.Helper()
	kind := "CHILD_SA"
	if options.ikeCollision {
		kind = "IKE_SA"
	}
	collisionDetected := strings.Contains(logIncrement, "detected rekey collision") ||
		strings.Contains(logIncrement, "detected IKE_REKEY collision with IKE_REKEY")
	if options.postQuantum && !options.ikeCollision {
		collisionDetected = strings.Contains(logIncrement, "colliding passive rekeying for CHILD_SA")
	}
	if !collisionDetected {
		t.Fatalf("strongSwan log does not prove a detected %s collision", kind)
	}
	var branch rekeyCollisionBranch
	switch {
	case strings.Contains(logIncrement, kind+" rekey collision won"):
		branch = rekeyCollisionGoReplacementLoses
	case strings.Contains(logIncrement, kind+" rekey collision lost"):
		branch = rekeyCollisionPeerReplacementLoses
	default:
		t.Fatalf("strongSwan log does not report the %s collision result", kind)
	}
	if options.postQuantum {
		if !strings.Contains(logIncrement, "multi-KE rekeying") {
			t.Fatal("strongSwan log does not prove collision resolution before the additional key exchange")
		}
		return branch
	}
	if kind == "CHILD_SA" {
		deleteEvidence := "deleting old child"
		if branch == rekeyCollisionPeerReplacementLoses {
			deleteEvidence = "deleting redundant child"
		}
		if !strings.Contains(logIncrement, deleteEvidence) {
			t.Fatalf("strongSwan log does not prove expected Child deletion %q", deleteEvidence)
		}
	}
	return branch
}

func assertChildRekeyCollisionOuterEvidence(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	converged rekeySASnapshot,
	probe rekeySASnapshot,
) {
	t.Helper()
	if capture.ipv4Fragments != 0 || capture.rawESP != 0 {
		t.Fatalf("Child collision used IPv4 fragmentation or raw ESP: fragments=%d rawESP=%d", capture.ipv4Fragments, capture.rawESP)
	}
	if initial.ike != converged.ike || converged.ike != probe.ike ||
		initial.child == converged.child || converged.child == probe.child {
		t.Fatalf("Child collision changed the wrong SAs: initial=%+v converged=%+v probe=%+v", initial, converged, probe)
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build Child collision exchanges: %v", exchangeError)
	}
	peerAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	creates := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	informationals := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	localCreates, peerCreates := splitRekeyCollisionExchanges(creates, peerAddress)
	if len(localCreates) != 1 || len(peerCreates) != 2 || len(informationals) != 3 {
		t.Fatalf("unexpected Child collision exchange counts: local CREATE=%d peer CREATE=%d INFO=%d", len(localCreates), len(peerCreates), len(informationals))
	}
	localCreate := localCreates[0]
	peerCreate := peerCreates[0]
	probeCreate := peerCreates[1]
	assertSimultaneousRekeyRequests(t, localCreate, peerCreate)
	collisionInformationals := common.Filter(informationals, func(exchange *rekeyOuterExchange) bool {
		return exchange.firstIndex < probeCreate.firstIndex
	})
	probeInformationals := common.Filter(informationals, func(exchange *rekeyOuterExchange) bool {
		return exchange.firstIndex >= probeCreate.firstIndex
	})
	if len(collisionInformationals) != 2 || len(probeInformationals) != 1 {
		t.Fatalf("Child collision did not produce two collision Deletes and one probe Delete: collision=%d probe=%d", len(collisionInformationals), len(probeInformationals))
	}
	localDeletes, peerDeletes := splitRekeyCollisionExchanges(collisionInformationals, peerAddress)
	if len(localDeletes) != 1 || len(peerDeletes) != 1 {
		t.Fatalf("Child collision Deletes did not come from both creators: Go=%d strongSwan=%d", len(localDeletes), len(peerDeletes))
	}
	if localCreate.key.messageID != 0 || localDeletes[0].key.messageID != 1 {
		t.Fatalf("Go Child collision MID space is not CREATE=0/Delete=1: %d/%d", localCreate.key.messageID, localDeletes[0].key.messageID)
	}
	if peerDeletes[0].key.messageID != peerCreate.key.messageID+1 ||
		probeCreate.key.messageID != peerDeletes[0].key.messageID+1 ||
		probeInformationals[0].key.messageID != probeCreate.key.messageID+1 {
		t.Fatalf("strongSwan Child collision/probe MID space is not contiguous: %d/%d/%d/%d", peerCreate.key.messageID, peerDeletes[0].key.messageID, probeCreate.key.messageID, probeInformationals[0].key.messageID)
	}
	assertRekeyCollisionExchange(t, localCreate, false)
	assertRekeyCollisionExchange(t, peerCreate, true)
	assertRekeyCollisionExchange(t, localDeletes[0], false)
	assertRekeyCollisionExchange(t, peerDeletes[0], true)
	assertRekeyCollisionExchange(t, probeCreate, true)
	assertRekeyCollisionExchange(t, probeInformationals[0], true)
	lastCollisionDelete := max(localDeletes[0].lastIndex, peerDeletes[0].lastIndex)
	if max(localCreate.lastIndex, peerCreate.lastIndex) >= min(localDeletes[0].firstIndex, peerDeletes[0].firstIndex) ||
		lastCollisionDelete >= probeCreate.firstIndex || probeCreate.lastIndex >= probeInformationals[0].firstIndex {
		t.Fatal("Child collision exchanges are not ordered as both CREATEs, both Deletes, then probe CREATE/Delete")
	}
	assertRekeyESPRange(t, capture.espPackets, initial.child, peerAddress, -1, min(localCreate.firstIndex, peerCreate.firstIndex))
	assertRekeyESPRange(t, capture.espPackets, converged.child, peerAddress, lastCollisionDelete, probeCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, probe.child, peerAddress, probeInformationals[0].lastIndex, int(^uint(0)>>1))
}

func assertIKERekeyCollisionOuterEvidence(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	converged rekeySASnapshot,
	probe rekeySASnapshot,
	branch rekeyCollisionBranch,
) {
	t.Helper()
	if capture.ipv4Fragments != 0 || capture.rawESP != 0 {
		t.Fatalf("IKE collision used IPv4 fragmentation or raw ESP: fragments=%d rawESP=%d", capture.ipv4Fragments, capture.rawESP)
	}
	if initial.ike == converged.ike || converged.ike != probe.ike ||
		initial.child != converged.child || converged.child == probe.child {
		t.Fatalf("IKE collision changed the wrong SAs: initial=%+v converged=%+v probe=%+v", initial, converged, probe)
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build IKE collision exchanges: %v", exchangeError)
	}
	peerAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	oldCreates := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	localCreates, peerCreates := splitRekeyCollisionExchanges(oldCreates, peerAddress)
	if len(localCreates) != 1 || len(peerCreates) != 1 {
		t.Fatalf("unexpected IKE collision CREATE counts: Go=%d strongSwan=%d", len(localCreates), len(peerCreates))
	}
	localCreate := localCreates[0]
	peerCreate := peerCreates[0]
	assertSimultaneousRekeyRequests(t, localCreate, peerCreate)
	oldDeletes := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	survivorCreates := rekeyExchangesFor(exchanges, converged.ike, rekeyExchangeCreateChildSA)
	survivorDeletes := rekeyExchangesFor(exchanges, converged.ike, rekeyExchangeInformational)
	if len(oldDeletes) != 1 || len(survivorCreates) != 1 || len(survivorDeletes) != 1 {
		t.Fatalf("unexpected IKE collision survivor exchanges: old Delete=%d probe CREATE=%d probe Delete=%d", len(oldDeletes), len(survivorCreates), len(survivorDeletes))
	}
	probeCreate := survivorCreates[0]
	probeDelete := survivorDeletes[0]
	redundantDeletes := common.Filter(exchanges, func(exchange *rekeyOuterExchange) bool {
		return exchange.key.exchangeType == rekeyExchangeInformational && exchange.key.pair != initial.ike && exchange.key.pair != converged.ike
	})
	if len(redundantDeletes) != 1 {
		t.Fatalf("IKE collision did not delete exactly one redundant new IKE SA: %d", len(redundantDeletes))
	}
	redundantDelete := redundantDeletes[0]
	if redundantDelete.key.messageID != 0 {
		t.Fatalf("redundant IKE Delete did not start its new-IKE MID space at zero: %d", redundantDelete.key.messageID)
	}
	expectedOldDeleteFromPeer := branch == rekeyCollisionGoReplacementLoses
	expectedRedundantDeleteFromPeer := branch == rekeyCollisionPeerReplacementLoses
	if (oldDeletes[0].request.source == peerAddress) != expectedOldDeleteFromPeer {
		t.Fatal("old IKE SA was not deleted by the surviving exchange initiator")
	}
	if probeCreate.request.source != peerAddress || probeDelete.request.source != peerAddress {
		t.Fatal("surviving IKE SA Child probe was not initiated by strongSwan")
	}
	assertRekeyCollisionExchange(t, localCreate, false)
	assertRekeyCollisionExchange(t, peerCreate, true)
	assertRekeyCollisionExchange(t, oldDeletes[0], expectedOldDeleteFromPeer)
	assertRekeyCollisionExchange(t, redundantDelete, true)
	probeFromOriginalInitiator := branch == rekeyCollisionGoReplacementLoses
	assertRekeyCollisionExchange(t, probeCreate, probeFromOriginalInitiator)
	assertRekeyCollisionExchange(t, probeDelete, probeFromOriginalInitiator)
	if (redundantDelete.request.source == peerAddress) != expectedRedundantDeleteFromPeer {
		t.Fatal("redundant new IKE SA was not deleted by its expected creator")
	}
	if probeCreate.key.messageID != 0 || probeDelete.key.messageID != 1 {
		t.Fatalf("surviving IKE Child probe MID space did not start at zero: %d/%d", probeCreate.key.messageID, probeDelete.key.messageID)
	}
	winnerCreate := localCreate
	if expectedOldDeleteFromPeer {
		winnerCreate = peerCreate
	}
	if oldDeletes[0].key.messageID != winnerCreate.key.messageID+1 {
		t.Fatalf("surviving exchange initiator did not delete old IKE with the next MID: CREATE=%d Delete=%d", winnerCreate.key.messageID, oldDeletes[0].key.messageID)
	}
	lastCollisionDelete := max(oldDeletes[0].lastIndex, redundantDelete.lastIndex)
	if max(localCreate.lastIndex, peerCreate.lastIndex) >= min(oldDeletes[0].firstIndex, redundantDelete.firstIndex) ||
		lastCollisionDelete >= probeCreate.firstIndex || probeCreate.lastIndex >= probeDelete.firstIndex {
		t.Fatal("IKE collision exchanges are not ordered as both CREATEs, old/redundant Deletes, then survivor Child probe")
	}
	assertRekeyESPRange(t, capture.espPackets, initial.child, peerAddress, -1, min(localCreate.firstIndex, peerCreate.firstIndex))
	assertRekeyESPRange(t, capture.espPackets, converged.child, peerAddress, lastCollisionDelete, probeCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, probe.child, peerAddress, probeDelete.lastIndex, int(^uint(0)>>1))
}

func splitRekeyCollisionExchanges(
	exchanges []*rekeyOuterExchange,
	peerAddress netip.Addr,
) ([]*rekeyOuterExchange, []*rekeyOuterExchange) {
	local := common.Filter(exchanges, func(exchange *rekeyOuterExchange) bool {
		return exchange.request.source != peerAddress
	})
	peer := common.Filter(exchanges, func(exchange *rekeyOuterExchange) bool {
		return exchange.request.source == peerAddress
	})
	return local, peer
}

func assertSimultaneousRekeyRequests(
	t *testing.T,
	local *rekeyOuterExchange,
	peer *rekeyOuterExchange,
) {
	t.Helper()
	if max(local.request.index, peer.request.index) >= min(local.response.index, peer.response.index) {
		t.Fatalf(
			"CREATE_CHILD_SA requests were not simultaneously in flight: Go=%d/%d strongSwan=%d/%d",
			local.request.index,
			local.response.index,
			peer.request.index,
			peer.response.index,
		)
	}
}

func assertRekeyCollisionExchange(
	t *testing.T,
	exchange *rekeyOuterExchange,
	originalInitiator bool,
) {
	t.Helper()
	assertRekeyExchangeNATT(t, exchange)
	if exchange.request.flags&rekeyFlagResponse != 0 || exchange.response.flags&rekeyFlagResponse == 0 {
		t.Fatalf("collision exchange has invalid request/response flags: %02x/%02x", exchange.request.flags, exchange.response.flags)
	}
	if (exchange.request.flags&rekeyFlagInitiator != 0) != originalInitiator ||
		(exchange.response.flags&rekeyFlagInitiator != 0) == originalInitiator {
		t.Fatalf("collision exchange has invalid original-initiator roles: request=%02x response=%02x", exchange.request.flags, exchange.response.flags)
	}
	if exchange.request.source != exchange.response.destination || exchange.request.destination != exchange.response.source {
		t.Fatal("collision exchange did not reverse its real outer direction")
	}
}

var _ net.PacketConn = (*rekeyCollisionPacketConn)(nil)
