package ikev2

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	sessionInboxEventLimit = 256
	sessionInboxByteLimit  = 128 * 1024
	natKeepaliveInterval   = 20 * time.Second
)

type sessionEventKind uint8

const (
	sessionEventIKE sessionEventKind = iota
	sessionEventPathFailed
	sessionEventPathDialed
)

type sessionEvent struct {
	kind       sessionEventKind
	buffer     *buf.Buffer
	path       ikePath
	candidates []M.Socksaddr
	err        error
}

type sessionInbox struct {
	access      sync.Mutex
	events      []sessionEvent
	packetBytes int
	closed      bool
	ready       chan struct{}
}

type pendingSeenPath struct {
	path ikePath
}

type childSA struct {
	esp            *espSA
	suite          childCryptoSuite
	diffieHellman  transformID
	localSelectors []trafficSelector
	peerSelectors  []trafficSelector
	softLifetime   time.Time
	hardLifetime   time.Time
	retireAt       time.Time
}

type dataSnapshot struct {
	outbound    *espSA
	inbound     []*espSA
	localRanges []addressRange
	peerRanges  []addressRange
	mtu         int
	path        ikePath
}

type ikeSession struct {
	ctx                     context.Context
	cancel                  context.CancelFunc
	transportCtx            context.Context
	cancelTransport         context.CancelFunc
	handshakeEstablished    atomic.Bool
	logger                  logger.ContextLogger
	runtime                 sessionRuntime
	postQuantum             PostQuantumKeyExchangeMode
	client                  *Client
	server                  *Server
	responder               *responderState
	inbox                   sessionInbox
	wake                    chan struct{}
	timer                   *time.Timer
	path                    ikePath
	candidatePath           ikePath
	remainingCandidates     []M.Socksaddr
	pendingRRCPath          ikePath
	dialing                 bool
	awaitingCandidateDial   bool
	dialWait                sync.WaitGroup
	networkChangePending    bool
	mobike                  bool
	peerSupportsNATT        bool
	peerNoNATsAllowed       bool
	localBehindNAT          bool
	remoteBehindNAT         bool
	peerAdditionalAddresses []netip.Addr
	natMappingSA            *ikeSA
	natMappingHash          []byte
	natMappingChanged       bool
	natMappingProbe         bool
	mtu                     int
	tunnelConfiguration     TunnelConfiguration
	ike                     *ikeSA
	retiredIKE              []*ikeSA
	child                   *childSA
	retiredChildren         []*childSA
	pendingIKE              *ikeSA
	pendingChild            *childSA
	previousOutbound        *childSA
	operation               *localOperation
	peerRekey               *peerRekey
	lastInbound             time.Time
	lastESPInbound          atomic.Int64
	lastESPOutbound         atomic.Int64
	outboundWakeup          atomic.Bool
	outboundAccess          sync.Mutex
	keepaliveAt             time.Time
	childRekeyRetryAt       time.Time
	ikeRekeyRetryAt         time.Time
	childRekeyGroup         transformID
	childRekeyRetries       int
	childRekeyWithoutPFS    bool
	followupFailures        int
	networkChanged          atomic.Bool
	latestSeenPath          atomic.Pointer[pendingSeenPath]
	displacementRequested   atomic.Bool
	displacementPending     atomic.Bool
	displacementProbeAt     time.Time
	serverIKESPIs           map[uint64]struct{}
	serverChildSPIs         map[uint32]struct{}
	snapshot                atomic.Pointer[dataSnapshot]
}

func (e sessionEvent) release() {
	if e.buffer != nil {
		e.buffer.Release()
	}
}

func (q *sessionInbox) push(event sessionEvent) bool {
	packetLength := 0
	if event.buffer != nil {
		packetLength = event.buffer.Len()
	}
	q.access.Lock()
	if q.closed || event.kind == sessionEventIKE && (len(q.events) >= sessionInboxEventLimit || q.packetBytes+packetLength > sessionInboxByteLimit) {
		q.access.Unlock()
		return false
	}
	q.events = append(q.events, event)
	q.packetBytes += packetLength
	q.access.Unlock()
	q.notify()
	return true
}

func (q *sessionInbox) pop() (sessionEvent, bool) {
	q.access.Lock()
	defer q.access.Unlock()
	if len(q.events) == 0 {
		return sessionEvent{}, false
	}
	event := q.events[0]
	if event.buffer != nil {
		q.packetBytes -= event.buffer.Len()
	}
	if len(q.events) == 1 {
		q.events = nil
	} else {
		q.events[0] = sessionEvent{}
		q.events = q.events[1:]
		q.notify()
	}
	return event, true
}

func (q *sessionInbox) close() []sessionEvent {
	q.access.Lock()
	defer q.access.Unlock()
	events := q.events
	q.events = nil
	q.packetBytes = 0
	q.closed = true
	return events
}

func (q *sessionInbox) notify() {
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

func newIKESession(ctx context.Context, logger logger.ContextLogger, postQuantum PostQuantumKeyExchangeMode, runtime sessionRuntime) *ikeSession {
	return &ikeSession{
		ctx:         ctx,
		logger:      logger,
		runtime:     runtime,
		postQuantum: postQuantum,
		inbox:       sessionInbox{ready: make(chan struct{}, 1)},
		wake:        make(chan struct{}, 1),
		timer:       time.NewTimer(time.Hour),
	}
}

func (s *ikeSession) interrupt() {
	if s.cancel != nil {
		s.cancel()
	}
	if !s.handshakeEstablished.Load() && s.cancelTransport != nil {
		s.cancelTransport()
	}
}

func (s *ikeSession) cloneTunnelConfiguration() TunnelConfiguration {
	configuration := s.tunnelConfiguration
	configuration.Addresses = slices.Clone(configuration.Addresses)
	configuration.Routes = slices.Clone(configuration.Routes)
	configuration.DNS = slices.Clone(configuration.DNS)
	configuration.SearchDomains = slices.Clone(configuration.SearchDomains)
	return configuration
}

func (s *ikeSession) applyTunnelConfiguration(mtu uint32, path ikePath) error {
	if s.client == nil || path == nil || s.child == nil {
		return nil
	}
	frontHeadroom := max(s.client.FrontHeadroom(), PacketFrontHeadroom+path.outerFrontHeadroom())
	rearHeadroom := max(s.client.RearHeadroom(), PacketRearHeadroom+path.outerRearHeadroom())
	if mtu == s.tunnelConfiguration.MTU &&
		frontHeadroom == s.tunnelConfiguration.FrontHeadroom &&
		rearHeadroom == s.tunnelConfiguration.RearHeadroom {
		return nil
	}
	s.tunnelConfiguration.MTU = mtu
	s.tunnelConfiguration.FrontHeadroom = frontHeadroom
	s.tunnelConfiguration.RearHeadroom = rearHeadroom
	if s.client.options.OnTunnelConfiguration != nil {
		err := s.client.options.OnTunnelConfiguration(s.cloneTunnelConfiguration())
		if err != nil {
			return E.Cause1(errTunnelConfigurationFailed, err)
		}
	}
	return nil
}

func (s *ikeSession) post(event sessionEvent) bool {
	if s.inbox.push(event) {
		return true
	}
	event.release()
	s.logger.DebugContext(s.ctx, "drop IKEv2 event because the session inbox is full or closed")
	return false
}

func (s *ikeSession) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *ikeSession) established() bool {
	return s.child != nil
}

func (s *ikeSession) displacementTimeout() time.Duration {
	return min(displacementProbeTimeout, s.runtime.requestTimeout)
}

func (s *ikeSession) clearDisplacementPending() {
	if s.displacementPending.Swap(false) && s.server != nil {
		s.server.sessionAccess.Lock()
		s.server.signalDisplacementChangedLocked()
		s.server.sessionAccess.Unlock()
	}
}

func (s *ikeSession) runEstablished() error {
	for {
		now := time.Now()
		err := s.maintain(now)
		if err != nil {
			return err
		}
		s.timer.Reset(s.nextDeadline(now).Sub(now))
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-s.inbox.ready:
			event, loaded := s.inbox.pop()
			if loaded {
				err = s.handleEvent(event)
				event.release()
			}
		case <-s.timer.C:
		case <-s.wake:
			if seen := s.latestSeenPath.Swap(nil); seen != nil {
				if s.server != nil && s.mobike {
					err = s.requestReturnRoutabilityCheck(seen.path)
				} else {
					s.followPeerPath(seen.path, false)
				}
			}
			if err == nil && s.displacementRequested.Swap(false) {
				err = s.startDisplacementProbe()
			}
			if err == nil && s.networkChanged.Swap(false) {
				err = s.handleNetworkChanged()
			}
		}
		if err != nil {
			return err
		}
	}
}

func (s *ikeSession) handleEvent(event sessionEvent) error {
	switch event.kind {
	case sessionEventIKE:
		return s.handleIKEPacket(event.buffer.Bytes(), event.path)
	case sessionEventPathFailed:
		return s.handlePathFailed(event.path, event.err)
	default:
		return s.handlePathDialed(event.path, event.candidates, event.err)
	}
}

func (s *ikeSession) followPeerPath(path ikePath, addressUpdate bool) {
	if s.server == nil || s.mobike && !addressUpdate || samePath(s.path, path) {
		return
	}
	previous := s.path
	s.path = path
	s.server.attachPath(s, path)
	s.updateMTU()
	s.publish()
	s.server.detachPath(s, previous)
}

func samePath(left ikePath, right ikePath) bool {
	leftUDP, leftIsUDP := left.(*serverUDPPath)
	rightUDP, rightIsUDP := right.(*serverUDPPath)
	if leftIsUDP && rightIsUDP {
		return leftUDP.listener == rightUDP.listener && leftUDP.peer == rightUDP.peer && leftUDP.local == rightUDP.local
	}
	return left == right
}

func (s *ikeSession) findIKESA(header ikeHeader) *ikeSA {
	if s.ike.matches(header) {
		return s.ike
	}
	return common.Find(s.retiredIKE, func(sa *ikeSA) bool {
		return sa.matches(header)
	})
}

func (s *ikeSession) handleIKEPacket(packet []byte, path ikePath) error {
	header, err := parseIKEHeader(packet)
	if err != nil {
		s.logger.DebugContext(s.ctx, "discard invalid IKE message: ", err)
		return nil
	}
	if header.exchangeType == exchangeTypeIKESAInit {
		if s.responder != nil {
			s.handleInitialRetransmission(packet, path)
		}
		return nil
	}
	sa := s.findIKESA(header)
	if sa == nil || (header.flags&ikeFlagInitiator != 0) == sa.localIsInitiator {
		s.logger.DebugContext(s.ctx, "discard IKE message for an unknown IKE SA")
		return nil
	}
	response := header.flags&ikeFlagResponse != 0
	if response {
		if sa.pending == nil || header.messageID != sa.pending.messageID || header.exchangeType != sa.pending.exchange {
			return nil
		}
	} else if sa.lastResponse != nil && header.messageID == sa.lastResponse.messageID {
		envelope, openError := sa.openEnvelope(packet, header, sa.lastResponse.requestCipher)
		if openError == nil && envelope.fragmentNumber <= 1 {
			now := time.Now()
			s.lastInbound = now
			s.clearDisplacementPending()
			if s.server != nil && s.mobike && !samePath(s.path, path) {
				minInterval := min(200*time.Millisecond, s.runtime.retransmissionDelays[0])
				if now.Sub(sa.lastResponse.unverifiedSentAt) >= minInterval {
					sa.lastResponse.unverifiedSentAt = now
					s.writeIKE(path, sa.lastResponse.packets)
				}
				return s.requestReturnRoutabilityCheck(path)
			}
			s.writeIKE(path, sa.lastResponse.packets)
		}
		return nil
	} else if header.messageID != sa.nextRemoteMessageID {
		return nil
	}
	message, err := sa.open(packet, header)
	if err != nil {
		if syntaxError, loaded := E.Cast[*ikeSyntaxError](err); !response && loaded {
			s.lastInbound = time.Now()
			return s.rejectMalformedRequest(sa, header, syntaxError, path)
		}
		s.logger.DebugContext(s.ctx, "discard unauthenticated or invalid IKE message: ", err)
		return nil
	}
	s.lastInbound = time.Now()
	s.clearDisplacementPending()
	if message == nil {
		return nil
	}
	if response {
		sa.pending = nil
		sa.nextLocalMessageID++
		return s.handleResponse(sa, message, path)
	}
	return s.handleRequest(sa, message, path)
}

func (s *ikeSession) rejectMalformedRequest(sa *ikeSA, header ikeHeader, syntaxError *ikeSyntaxError, path ikePath) error {
	s.logger.DebugContext(s.ctx, "reject malformed IKE request: ", syntaxError)
	notification := &notifyPayload{notificationType: notificationTypeInvalidSyntax}
	if criticalError, loaded := E.Cast[*unsupportedCriticalPayloadError](syntaxError); loaded {
		notification = &notifyPayload{notificationType: notificationTypeUnsupportedCriticalPayload, data: []byte{byte(criticalError.payloadType)}}
	}
	_, err := s.sendResponse(sa, header, []payloadBody{notification}, path)
	if s.responder != nil && !s.established() {
		return E.Errors(syntaxError, err)
	}
	return err
}

func (s *ikeSession) writeIKE(path ikePath, packets [][]byte) {
	err := path.writeIKE(packets)
	if err != nil {
		s.logger.DebugContext(s.ctx, "write IKE message: ", err)
	}
}

func (s *ikeSession) requestPath() ikePath {
	if s.operation != nil && s.operation.kind == localOperationRRC && s.operation.path != nil {
		return s.operation.path
	}
	if s.candidatePath != nil {
		return s.candidatePath
	}
	return s.path
}

func (s *ikeSession) sendRequest(sa *ikeSA, exchange exchangeType, payloads []payloadBody) (*ikeProtectedMessage, error) {
	path := s.requestPath()
	header := sa.header(exchange, sa.nextLocalMessageID, false)
	packets, firstPayload, payloadData, err := sa.protect(header, payloads, path.fragmentSize())
	if err != nil {
		return nil, err
	}
	sa.pending = &ikeLocalRequest{
		messageID:    header.messageID,
		exchange:     exchange,
		packets:      packets,
		retransmitAt: time.Now().Add(s.runtime.retransmissionDelays[0]),
	}
	s.writeIKE(path, packets)
	return &ikeProtectedMessage{header: header, firstPayload: firstPayload, payloadData: payloadData}, nil
}

func (s *ikeSession) sendResponse(sa *ikeSA, requestHeader ikeHeader, payloads []payloadBody, path ikePath) (*ikeProtectedMessage, error) {
	header := sa.header(requestHeader.exchangeType, requestHeader.messageID, true)
	packets, firstPayload, payloadData, err := sa.protect(header, payloads, path.fragmentSize())
	if err != nil {
		return nil, err
	}
	sa.lastResponse = &ikeCachedResponse{messageID: requestHeader.messageID, packets: packets, requestCipher: sa.cipher}
	sa.nextRemoteMessageID++
	s.writeIKE(path, packets)
	return &ikeProtectedMessage{header: header, firstPayload: firstPayload, payloadData: payloadData}, nil
}

func (s *ikeSession) sendDelete() {
	if s.ike == nil || s.path == nil {
		return
	}
	messageIDs := []uint32{s.ike.nextLocalMessageID}
	if s.ike.pending != nil {
		messageIDs = append(messageIDs, s.ike.nextLocalMessageID+1)
	}
	var packets [][]byte
	for _, messageID := range messageIDs {
		header := s.ike.header(exchangeTypeInformational, messageID, false)
		messagePackets, _, _, err := s.ike.protect(header, []payloadBody{&deletePayload{protocolID: protocolIDIKE}}, s.path.fragmentSize())
		if err != nil {
			return
		}
		packets = append(packets, messagePackets...)
	}
	err := s.path.writeFinalIKE(packets)
	if err != nil {
		s.logger.DebugContext(s.ctx, "write IKE delete: ", err)
	}
	if s.candidatePath != nil && !samePath(s.candidatePath, s.path) {
		_ = s.candidatePath.writeFinalIKE(packets)
	}
}

func notificationPayloads(notification notificationType) []payloadBody {
	return []payloadBody{&notifyPayload{notificationType: notification}}
}

func errorNotification(payloads []payloadBody) *notifyPayload {
	for _, payload := range payloads {
		notification, loaded := payload.(*notifyPayload)
		if loaded && notification.notificationType < 16384 {
			return notification
		}
	}
	return nil
}

func findNotification(payloads []payloadBody, notification notificationType) *notifyPayload {
	for _, payload := range payloads {
		body, loaded := payload.(*notifyPayload)
		if loaded && body.notificationType == notification {
			return body
		}
	}
	return nil
}

func (s *ikeSession) handleRequest(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	if !s.established() {
		return s.handleResponderHandshake(sa, message, path)
	}
	var payloads []payloadBody
	var err error
	switch message.header.exchangeType {
	case exchangeTypeCreateChildSA:
		payloads, err = s.handleCreateChildSARequest(sa, message)
	case exchangeTypeIKEFollowupKE:
		payloads, err = s.handleFollowupRequest(sa, message)
	case exchangeTypeInformational:
		return s.handleInformationalRequest(sa, message, path)
	default:
		payloads = notificationPayloads(notificationTypeInvalidSyntax)
	}
	if err != nil {
		return err
	}
	if s.pendingChild != nil {
		s.publish()
	}
	_, err = s.sendResponse(sa, message.header, payloads, path)
	if err != nil {
		return err
	}
	s.followPeerPath(path, false)
	if s.pendingIKE != nil {
		s.installIKE(s.pendingIKE)
		s.pendingIKE = nil
	}
	if s.pendingChild != nil {
		s.previousOutbound = s.child
		s.installChild(s.pendingChild)
		s.pendingChild = nil
		err = s.applyTunnelConfiguration(uint32(s.mtu), s.path)
		if err != nil {
			return err
		}
	}
	if s.server != nil && s.mobike && !samePath(s.path, path) {
		return s.requestReturnRoutabilityCheck(path)
	}
	return nil
}

func (s *ikeSession) handleResponse(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	operation := s.operation
	if operation == nil || operation.owner != sa {
		return nil
	}
	s.followPeerPath(path, false)
	switch operation.kind {
	case localOperationDPD:
		s.operation = nil
		if s.client != nil {
			s.observeNATMapping(sa, message.payloads, s.path)
		} else if s.server != nil && s.mobike && operation.cookie2 != nil && operation.path != nil {
			cookie2 := findNotification(message.payloads, notificationTypeCookie2)
			if cookie2 != nil && bytes.Equal(cookie2.data, operation.cookie2) && samePath(path, operation.path) && !samePath(s.path, path) {
				s.pendingRRCPath = nil
				s.followPeerPath(operation.path, true)
			}
		}
		if s.server != nil && s.pendingRRCPath != nil && !samePath(s.path, s.pendingRRCPath) {
			return s.startReturnRoutabilityCheck(s.pendingRRCPath)
		}
		return nil
	case localOperationRRC:
		return s.completeReturnRoutabilityCheck(operation, message, path)
	case localOperationMOBIKE:
		return s.completeMOBIKEUpdate(operation, message)
	default:
		err := s.handleRekeyResponse(operation, message)
		if err == nil && s.operation == nil && s.server != nil && s.pendingRRCPath != nil && !samePath(s.path, s.pendingRRCPath) {
			return s.startReturnRoutabilityCheck(s.pendingRRCPath)
		}
		return err
	}
}

func (s *ikeSession) startDPD() error {
	operation := &localOperation{kind: localOperationDPD, owner: s.ike}
	var payloads []payloadBody
	if s.client != nil && s.mobike && s.udpNATTraversalPath() != nil {
		payloads = buildNATDetectionPayloads(s.ike.initiatorSPI, s.ike.responderSPI, s.path.localAddress(), s.path.peerAddress())
	} else if s.server != nil && s.mobike {
		operation.cookie2 = make([]byte, mobikeCookie2Length)
		rand.Read(operation.cookie2)
		payloads = []payloadBody{&notifyPayload{notificationType: notificationTypeCookie2, data: operation.cookie2}}
	}
	s.operation = operation
	_, err := s.sendRequest(s.ike, exchangeTypeInformational, payloads)
	return err
}

func (s *ikeSession) observeNATMapping(sa *ikeSA, payloads []payloadBody, path ikePath) {
	supported, localBehindNAT, remoteBehindNAT := detectNAT(sa.initiatorSPI, sa.responderSPI, payloads, path.localAddress(), path.peerAddress())
	if supported {
		wasBehindNAT := s.localBehindNAT
		s.localBehindNAT = localBehindNAT
		s.remoteBehindNAT = remoteBehindNAT
		if localBehindNAT && !wasBehindNAT {
			s.keepaliveAt = time.Now().Add(natKeepaliveInterval)
		}
	}
	destination := findNotification(payloads, notificationTypeNATDetectionDestinationIP)
	if destination == nil {
		return
	}
	if s.natMappingSA == sa && s.natMappingHash != nil && !bytes.Equal(s.natMappingHash, destination.data) {
		s.logger.InfoContext(s.ctx, "NAT mapping changed, updating IKEv2 SA addresses")
		s.natMappingChanged = true
	}
	s.natMappingSA = sa
	s.natMappingHash = bytes.Clone(destination.data)
}

func (s *ikeSession) startDisplacementProbe() error {
	if !s.displacementProbeAt.IsZero() {
		return nil
	}
	s.displacementProbeAt = time.Now()
	if s.operation != nil {
		return nil
	}
	return s.startDPD()
}

func (s *ikeSession) maintain(now time.Time) error {
	s.retireExpired(now)
	if s.peerRekey != nil && now.After(s.peerRekey.followup.deadline) {
		s.releasePeerRekey()
	}
	if !now.Before(s.ike.hardLifetime) {
		return E.New("IKE SA reached its hard lifetime")
	}
	if !now.Before(s.child.hardLifetime) {
		return E.New("Child SA reached its hard lifetime")
	}
	if !s.displacementProbeAt.IsZero() {
		if s.lastActivity().After(s.displacementProbeAt) {
			s.displacementProbeAt = time.Time{}
			s.clearDisplacementPending()
		} else if !now.Before(s.displacementProbeAt.Add(s.displacementTimeout())) {
			return errSessionDisplaced
		}
	}
	keepalivePath := s.keepalivePath()
	if keepalivePath != nil && !now.Before(s.keepaliveAt) {
		s.keepaliveAt = now.Add(natKeepaliveInterval)
		err := keepalivePath.writeKeepalive()
		if err != nil {
			s.logger.DebugContext(s.ctx, "write NAT keepalive: ", err)
		}
	}
	operation := s.operation
	if operation != nil {
		if s.awaitingCandidateDial {
			return nil
		}
		pending := operation.owner.pending
		if now.Before(pending.retransmitAt) {
			return nil
		}
		if operation.kind == localOperationRRC {
			switchedPath := false
			if s.pendingRRCPath != nil && !samePath(s.pendingRRCPath, s.path) && !samePath(s.pendingRRCPath, operation.path) && operation.rrcSwitches < maxRRCPathSwitches {
				operation.path = s.pendingRRCPath
				s.pendingRRCPath = nil
				operation.rrcSwitches++
				operation.rrcHasFreshInbound = false
				operation.rrcAwaitingInbound = false
				switchedPath = true
			}
			if !operation.rrcProbedCurrent {
				operation.rrcProbedCurrent = true
				pending.attempt = 0
				pending.retransmitAt = now.Add(s.runtime.retransmissionDelays[0])
				s.writeIKE(s.path, pending.packets)
				if switchedPath || operation.rrcHasFreshInbound {
					operation.rrcHasFreshInbound = false
					operation.rrcAwaitingInbound = false
					s.writeIKE(operation.path, pending.packets)
				} else {
					operation.rrcAwaitingInbound = true
				}
				return nil
			}
			pending.attempt++
			if pending.attempt >= len(s.runtime.retransmissionDelays) {
				return errRetransmissionExhausted
			}
			if _, reliable := s.path.(*tcpPath); !reliable {
				s.writeIKE(s.path, pending.packets)
			}
			operation.rrcHasFreshInbound = false
			operation.rrcAwaitingInbound = false
			s.writeIKE(operation.path, pending.packets)
			pending.retransmitAt = now.Add(s.runtime.retransmissionDelays[pending.attempt])
			return nil
		}
		pending.attempt++
		if pending.attempt >= len(s.runtime.retransmissionDelays) {
			if s.candidatePath != nil || s.networkChangePending {
				return s.advanceMOBIKECandidate()
			}
			if operation.stage == localOperationDelete && operation.kind == localOperationIKERekey {
				s.finishDelete(operation)
				return nil
			}
			return errRetransmissionExhausted
		}
		path := s.requestPath()
		if _, reliable := path.(*tcpPath); !reliable {
			s.writeIKE(path, pending.packets)
		}
		if operation.kind == localOperationDPD && s.server != nil && s.mobike && operation.cookie2 != nil {
			if s.pendingRRCPath != nil && !samePath(s.pendingRRCPath, s.path) && !samePath(s.pendingRRCPath, operation.path) && operation.rrcSwitches < maxRRCPathSwitches {
				operation.path = s.pendingRRCPath
				s.pendingRRCPath = nil
				operation.rrcSwitches++
				operation.rrcHasFreshInbound = false
				operation.rrcAwaitingInbound = false
				s.writeIKE(operation.path, pending.packets)
			} else if operation.path != nil && !samePath(operation.path, s.path) {
				if operation.rrcHasFreshInbound || pending.attempt >= 2 {
					operation.rrcHasFreshInbound = false
					operation.rrcAwaitingInbound = false
					s.writeIKE(operation.path, pending.packets)
				} else {
					operation.rrcAwaitingInbound = true
				}
			}
		}
		pending.retransmitAt = now.Add(s.runtime.retransmissionDelays[pending.attempt])
		return nil
	}
	if s.server != nil && s.pendingRRCPath != nil && !samePath(s.path, s.pendingRRCPath) {
		return s.startReturnRoutabilityCheck(s.pendingRRCPath)
	}
	if s.candidatePath != nil || s.natMappingChanged {
		return s.startMOBIKEUpdate()
	}
	if s.natMappingProbeDue() {
		s.natMappingProbe = false
		return s.startDPD()
	}
	if s.peerRekey == nil {
		childDue := !now.Before(s.childRekeyRetryAt) && (!now.Before(s.child.softLifetime) || s.child.esp.needsRekey())
		ikeDue := !now.Before(s.ikeRekeyRetryAt) && !now.Before(s.ike.softLifetime)
		if childDue && (!ikeDue || s.child.hardLifetime.Before(s.ike.hardLifetime)) {
			return s.startChildRekey()
		}
		if ikeDue {
			return s.startIKERekey()
		}
	}
	if !now.Before(s.lastActivity().Add(s.runtime.dpdInterval)) {
		return s.startDPD()
	}
	livenessDeadline, livenessRequired := s.livenessDeadline()
	if livenessRequired && !now.Before(livenessDeadline) {
		return s.startDPD()
	}
	return nil
}

func (s *ikeSession) natMappingProbeDue() bool {
	return s.natMappingProbe && s.client != nil && s.mobike && s.udpNATTraversalPath() != nil && s.localBehindNAT
}

func (s *ikeSession) livenessDeadline() (time.Time, bool) {
	if s.client == nil {
		return time.Time{}, false
	}
	s.outboundWakeup.Store(true)
	lastActivity := s.lastActivity()
	if s.lastESPOutbound.Load() <= lastActivity.UnixNano() {
		return time.Time{}, false
	}
	s.outboundWakeup.Store(false)
	return lastActivity.Add(clientLivenessTimeout), true
}

func (s *ikeSession) lastActivity() time.Time {
	lastESP := s.lastESPInbound.Load()
	if lastESP > s.lastInbound.UnixNano() {
		return time.Unix(0, lastESP)
	}
	return s.lastInbound
}

func (s *ikeSession) nextDeadline(now time.Time) time.Time {
	deadlines := []time.Time{s.ike.hardLifetime, s.child.hardLifetime}
	if s.operation != nil {
		if !s.awaitingCandidateDial {
			deadlines = append(deadlines, s.operation.owner.pending.retransmitAt)
		}
	} else {
		deadlines = append(deadlines, s.lastActivity().Add(s.runtime.dpdInterval))
		livenessDeadline, livenessRequired := s.livenessDeadline()
		if livenessRequired {
			deadlines = append(deadlines, livenessDeadline)
		}
		if s.natMappingProbeDue() {
			deadlines = append(deadlines, now)
		}
		if s.peerRekey == nil {
			childRekeyAt := s.child.softLifetime
			if s.child.esp.needsRekey() {
				childRekeyAt = now
			}
			if s.childRekeyRetryAt.After(childRekeyAt) {
				childRekeyAt = s.childRekeyRetryAt
			}
			ikeRekeyAt := s.ike.softLifetime
			if s.ikeRekeyRetryAt.After(ikeRekeyAt) {
				ikeRekeyAt = s.ikeRekeyRetryAt
			}
			deadlines = append(deadlines, childRekeyAt, ikeRekeyAt)
		}
	}
	if s.peerRekey != nil {
		deadlines = append(deadlines, s.peerRekey.followup.deadline)
	}
	if s.keepalivePath() != nil {
		deadlines = append(deadlines, s.keepaliveAt)
	}
	if !s.displacementProbeAt.IsZero() {
		deadlines = append(deadlines, s.displacementProbeAt.Add(s.displacementTimeout()))
	}
	for _, sa := range s.retiredIKE {
		if sa.retireAt.After(now) {
			deadlines = append(deadlines, sa.retireAt)
		}
	}
	for _, child := range s.retiredChildren {
		if child.retireAt.After(now) {
			deadlines = append(deadlines, child.retireAt)
		}
	}
	return slices.MinFunc(deadlines, func(left time.Time, right time.Time) int {
		return left.Compare(right)
	})
}

func (s *ikeSession) retireExpired(now time.Time) {
	operation := s.operation
	retainedIKE := s.retiredIKE[:0]
	for _, sa := range s.retiredIKE {
		if now.Before(sa.retireAt) || operation != nil && (operation.owner == sa || operation.peerIKE == sa) {
			retainedIKE = append(retainedIKE, sa)
		} else {
			s.releaseIKESPI(sa.localSPI())
		}
	}
	clear(s.retiredIKE[len(retainedIKE):])
	s.retiredIKE = retainedIKE
	childrenBefore := len(s.retiredChildren)
	retainedChildren := s.retiredChildren[:0]
	for _, child := range s.retiredChildren {
		if now.Before(child.retireAt) || operation != nil && (operation.oldChild == child || operation.peerChild == child) {
			retainedChildren = append(retainedChildren, child)
		} else {
			if child == s.previousOutbound {
				s.previousOutbound = nil
			}
			s.releaseChildSPI(child.esp.inboundSPI)
		}
	}
	clear(s.retiredChildren[len(retainedChildren):])
	s.retiredChildren = retainedChildren
	if len(retainedChildren) != childrenBefore {
		s.publish()
	}
}

func (s *ikeSession) udpNATTraversalPath() *clientUDPPath {
	path, loaded := s.path.(*clientUDPPath)
	if !loaded || !path.natTraversal {
		return nil
	}
	return path
}

func (s *ikeSession) keepalivePath() *clientUDPPath {
	if !s.localBehindNAT {
		return nil
	}
	return s.udpNATTraversalPath()
}

func (s *ikeSession) installIKE(sa *ikeSA) {
	s.retiredIKE = common.Filter(s.retiredIKE, func(retired *ikeSA) bool {
		return retired != sa
	})
	old := s.ike
	old.retireAt = time.Now().Add(ikeSARekeyFallback)
	s.retiredIKE = append(s.retiredIKE, old)
	s.ike = sa
	sa.retireAt = time.Time{}
	s.logger.DebugContext(s.ctx, "IKE SA rekeyed")
	s.natMappingProbe = true
	s.scheduleIKELifetime()
	if s.operation != nil && s.operation.kind == localOperationDPD && s.operation.owner == old {
		old.pending = nil
		s.operation = nil
	}
}

func (s *ikeSession) scheduleIKELifetime() {
	s.ike.softLifetime, s.ike.hardLifetime = lifetimeDeadlines(s.runtime.ikeLifetime, time.Now())
	s.followupFailures = 0
	s.ikeRekeyRetryAt = time.Time{}
}

func (s *ikeSession) installChild(child *childSA) {
	s.retiredChildren = common.Filter(s.retiredChildren, func(retired *childSA) bool {
		return retired != child
	})
	if s.child != nil {
		s.child.retireAt = time.Now().Add(childSARekeyFallback)
		s.retiredChildren = append(s.retiredChildren, s.child)
		s.logger.DebugContext(s.ctx, "Child SA rekeyed")
	}
	s.child = child
	s.updateMTU()
	s.scheduleChildLifetime()
	s.publish()
}

func (s *ikeSession) mtuForPath(path ikePath) int {
	if s.child == nil {
		return 0
	}
	if s.server != nil && s.server.options.MTU > 0 {
		return int(s.server.options.MTU)
	}
	if s.client != nil && s.client.options.MTU > 0 {
		return int(s.client.options.MTU)
	}
	_, tcpEncapsulation := path.(*tcpPath)
	return outerMTU - encapsulationOverhead(path.peerAddress().Addr(), tcpEncapsulation) - s.child.esp.maximumOverhead()
}

func (s *ikeSession) updateMTU() {
	s.mtu = s.mtuForPath(s.path)
}

func (s *ikeSession) scheduleChildLifetime() {
	s.child.softLifetime, s.child.hardLifetime = lifetimeDeadlines(s.runtime.childLifetime, time.Now())
	s.childRekeyGroup = 0
	s.childRekeyRetries = 0
	s.followupFailures = 0
	s.childRekeyRetryAt = time.Time{}
}

func (s *ikeSession) retireChildAfterDelete(child *childSA) {
	if child == s.child {
		return
	}
	child.retireAt = time.Now().Add(childSADeleteOverlap)
}

func (s *ikeSession) publish() {
	inbound := []*espSA{s.child.esp}
	for _, child := range s.retiredChildren {
		inbound = append(inbound, child.esp)
	}
	if s.pendingChild != nil {
		inbound = append(inbound, s.pendingChild.esp)
	}
	outbound := s.child.esp
	if s.previousOutbound != nil {
		outbound = s.previousOutbound.esp
	}
	s.snapshot.Store(&dataSnapshot{
		outbound:    outbound,
		inbound:     inbound,
		localRanges: compileTrafficSelectors(s.child.localSelectors),
		peerRanges:  compileTrafficSelectors(s.child.peerSelectors),
		mtu:         s.mtu,
		path:        s.path,
	})
}

func (s *ikeSession) newChildSA(keys *ikeKeyMaterial, suite childCryptoSuite, diffieHellman transformID, seed []byte, localIsExchangeInitiator bool, inboundSPI uint32, outboundSPI uint32, localSelectors []trafficSelector, peerSelectors []trafficSelector) (*childSA, error) {
	esp, err := newESPSA(deriveChildKeyMaterial(keys, suite, seed), localIsExchangeInitiator, inboundSPI, outboundSPI, s.signal)
	if err != nil {
		return nil, err
	}
	return &childSA{
		esp:            esp,
		suite:          suite,
		diffieHellman:  diffieHellman,
		localSelectors: localSelectors,
		peerSelectors:  peerSelectors,
	}, nil
}

func (s *ikeSession) allocateIKESPI() uint64 {
	if s.server == nil {
		return generateIKESPI()
	}
	s.server.sessionAccess.Lock()
	defer s.server.sessionAccess.Unlock()
	for {
		spi := generateIKESPI()
		if s.server.ikeSessions[spi] == nil {
			s.server.ikeSessions[spi] = s
			s.serverIKESPIs[spi] = struct{}{}
			return spi
		}
	}
}

func (s *ikeSession) releaseIKESPI(spi uint64) {
	if s.server == nil {
		return
	}
	s.server.sessionAccess.Lock()
	defer s.server.sessionAccess.Unlock()
	if s.server.ikeSessions[spi] == s {
		delete(s.server.ikeSessions, spi)
		delete(s.serverIKESPIs, spi)
	}
}

func (s *ikeSession) allocateChildSPI() uint32 {
	if s.server == nil {
		return generateChildSPI()
	}
	s.server.sessionAccess.Lock()
	defer s.server.sessionAccess.Unlock()
	for {
		spi := generateChildSPI()
		if s.server.childSessions[spi] == nil {
			s.server.childSessions[spi] = s
			s.serverChildSPIs[spi] = struct{}{}
			return spi
		}
	}
}

func (s *ikeSession) releaseChildSPI(spi uint32) {
	if s.server == nil {
		return
	}
	s.server.sessionAccess.Lock()
	defer s.server.sessionAccess.Unlock()
	if s.server.childSessions[spi] == s {
		delete(s.server.childSessions, spi)
		delete(s.serverChildSPIs, spi)
	}
}

func (s *ikeSession) decryptESP(snapshot *dataSnapshot, buffer *buf.Buffer) (bool, bool) {
	spi := binary.BigEndian.Uint32(buffer.Bytes())
	association := common.Find(snapshot.inbound, func(candidate *espSA) bool {
		return candidate.inboundSPI == spi
	})
	if association == nil {
		buffer.Release()
		return false, false
	}
	advancedHighest, err := association.open(buffer)
	if err != nil {
		buffer.Release()
		s.logger.DebugContext(s.ctx, "discard invalid ESP packet: ", err)
		return false, false
	}
	err = validateInnerIPPacket(buffer.Bytes(), snapshot.peerRanges, snapshot.localRanges)
	if err != nil {
		buffer.Release()
		s.logger.DebugContext(s.ctx, "discard ESP packet outside negotiated traffic selectors: ", err)
		return false, false
	}
	s.lastESPInbound.Store(time.Now().UnixNano())
	s.clearDisplacementPending()
	return true, advancedHighest
}

func (s *ikeSession) recordSeenPath(path ikePath) {
	if s.latestSeenPath.Swap(&pendingSeenPath{path: path}) == nil {
		s.signal()
	}
}

func (s *ikeSession) receiveESP(buffer *buf.Buffer, path ikePath) *buf.Buffer {
	snapshot := s.snapshot.Load()
	if snapshot == nil {
		buffer.Release()
		return nil
	}
	opened, advancedHighest := s.decryptESP(snapshot, buffer)
	if !opened {
		return nil
	}
	if s.server != nil && advancedHighest && !samePath(snapshot.path, path) {
		s.recordSeenPath(path)
	}
	return buffer
}

func (s *ikeSession) receiveUDPESP(buffer *buf.Buffer, route udpPacketRoute) *buf.Buffer {
	snapshot := s.snapshot.Load()
	if snapshot == nil {
		buffer.Release()
		return nil
	}
	opened, advancedHighest := s.decryptESP(snapshot, buffer)
	if !opened {
		return nil
	}
	if s.server != nil && advancedHighest && !route.matchesPath(snapshot.path) {
		s.recordSeenPath(route.toPath())
	}
	return buffer
}

func (s *ikeSession) sealOutbound(buffers []*buf.Buffer) ([]*buf.Buffer, ikePath, error) {
	snapshot := s.snapshot.Load()
	if snapshot == nil {
		buf.ReleaseMulti(buffers)
		return nil, nil, ErrClientNotReady
	}
	sealed := buffers[:0]
	for _, buffer := range buffers {
		if buffer.IsEmpty() {
			buffer.Release()
			continue
		}
		if buffer.Len() > snapshot.mtu {
			s.logger.DebugContext(s.ctx, "discard outbound packet exceeding the tunnel MTU: ", buffer.Len(), " > ", snapshot.mtu)
			buffer.Release()
			continue
		}
		err := validateInnerIPPacket(buffer.Bytes(), snapshot.localRanges, snapshot.peerRanges)
		if err != nil {
			s.logger.DebugContext(s.ctx, "discard outbound packet: ", err)
			buffer.Release()
			continue
		}
		sealedBuffer, err := snapshot.outbound.seal(buffer)
		if err != nil {
			s.logger.DebugContext(s.ctx, "discard outbound packet: ", err)
			continue
		}
		sealed = append(sealed, sealedBuffer)
	}
	if len(sealed) != 0 {
		s.lastESPOutbound.Store(time.Now().UnixNano())
		if s.outboundWakeup.Load() && s.outboundWakeup.Swap(false) {
			s.signal()
		}
	}
	return sealed, snapshot.path, nil
}

func (s *ikeSession) closeSAs() {
	s.snapshot.Store(nil)
	if s.server == nil {
		return
	}
	s.server.releaseSession(s)
}
