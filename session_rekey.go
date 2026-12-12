package ikev2

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type rekeyStep uint8

const (
	rekeyStepCreate rekeyStep = iota
	rekeyStepFollowup
	rekeyStepDelete
)

type rekeyNonces struct {
	initiator []byte
	responder []byte
}

func resolveCollision(local rekeyNonces, peer rekeyNonces) (localWins bool, err error) {
	switch bytes.Compare(lowerRekeyNonce(local.initiator, local.responder), lowerRekeyNonce(peer.initiator, peer.responder)) {
	case 0:
		return false, E.New("rekey collision has equal lowest nonces")
	case 1:
		return true, nil
	default:
		return false, nil
	}
}

type childRekeyTx struct {
	step         rekeyStep
	sent         bool
	sa           *ikeSA
	old          *childSA
	preferred    transformID
	groupRetries int
	offer        []proposal
	inboundSPI   uint32
	chain        *kemChain
	nonces       rekeyNonces
	selection    childProposalSelection
	peer         *peerRekeyTx
	lost         bool
	deleteTarget *childSA
}

type ikeRekeyTx struct {
	step         rekeyStep
	sent         bool
	sa           *ikeSA
	preferred    transformID
	groupRetries int
	offer        []proposal
	localSPI     uint64
	chain        *kemChain
	nonces       rekeyNonces
	selection    ikeProposalSelection
	peer         *peerRekeyTx
	lost         bool
	deleteTarget *ikeSA
}

type peerRekeyTx struct {
	kind           rekeyExchangeKind
	sa             *ikeSA
	old            *childSA
	chain          *kemChain
	nonces         rekeyNonces
	childSelection childProposalSelection
	ikeSelection   ikeProposalSelection
	inboundSPI     uint32
	localSPI       uint64
	deadline       time.Duration
	childRekey     *childRekeyTx
	ikeRekey       *ikeRekeyTx
	redundant      bool
	child          *childSA
	ike            *ikeSA
}

func (s *peerSession) scheduleRekeys(now time.Duration) time.Duration {
	if s.childRekey != nil || s.ikeRekey != nil || s.peerRekey != nil || s.stagedIKE != nil {
		return 0
	}
	active := s.children.active()
	childAt := max(active.softAt, s.childRekeyRetryAt)
	if active.esp.needsRekey() {
		childAt = max(now, s.childRekeyRetryAt)
	}
	if staged := s.children.staged(); staged != nil && !staged.redundant {
		childAt = 0
	}
	ikeAt := max(s.ike.softAt, s.ikeRekeyRetryAt)
	childDue := childAt != 0 && now >= childAt
	ikeDue := now >= ikeAt
	switch {
	case childDue && (!ikeDue || active.hardAt < s.ike.hardAt):
		s.childRekey = &childRekeyTx{old: active}
		s.enqueue(s.childRekey)
		return 0
	case ikeDue:
		s.ikeRekey = &ikeRekeyTx{}
		s.enqueue(s.ikeRekey)
		return 0
	case childAt == 0:
		return ikeAt
	default:
		return min(childAt, ikeAt)
	}
}

func (s *peerSession) rekeyRetryDelay(notification *notifyPayload, step rekeyStep, hardAt time.Duration, now time.Duration) (time.Duration, error) {
	delay := s.runtime.retransmissionDelays[0]
	switch {
	case notification.notificationType == notificationTypeTemporaryFailure:
		return now + delay + rand.N(delay), nil
	case notification.notificationType == notificationTypeStateNotFound && step == rekeyStepFollowup:
		s.followupFailures++
		if s.followupFailures >= followupFailureLimit {
			return 0, E.New("additional key exchange retry limit exceeded")
		}
		return now + delay + rand.N(delay), nil
	case step != rekeyStepCreate:
		return 0, E.New("rekey failed with peer notification ", uint16(notification.notificationType))
	default:
		delay = max((hardAt-now)/2, delay)
		s.logger.WarnContext(s.ctx, "peer rejected rekey with notification ", uint16(notification.notificationType), ", retrying in ", delay.Round(time.Second))
		return now + delay, nil
	}
}

func (tx *childRekeyTx) priority() exchangePriority {
	if tx.step == rekeyStepDelete {
		return exchangePriorityDelete
	}
	return exchangePriorityRekey
}

func (tx *childRekeyTx) target() *ikeSA {
	if tx.step == rekeyStepFollowup {
		return tx.sa
	}
	return nil
}

func (tx *childRekeyTx) request(s *peerSession, sa *ikeSA, now time.Duration) (exchangeType, []payloadBody, error) {
	switch tx.step {
	case rekeyStepCreate:
		if s.children.active() != tx.old {
			s.childRekey = nil
			return 0, nil, nil
		}
		tx.sa = sa
		tx.sent = true
		tx.inboundSPI = s.allocateChildSPI()
		tx.offer = s.policy.espOffer(tx.inboundSPI)
		preferred := tx.preferred
		if preferred == transformIDKeyExchangeNone {
			preferred = tx.old.suite.keyExchanges.primary
		}
		if preferred == transformIDKeyExchangeNone {
			preferred = sa.channel.keys.suite.keyExchanges.primary
		}
		chain, err := newKEMChainInitiator(offeredKeyExchange(tx.offer, preferred), true)
		if err != nil {
			return 0, nil, E.Cause(err, "create Child rekey key exchange")
		}
		tx.chain = chain
		tx.nonces = rekeyNonces{initiator: generateIKENonce()}
		payloads := []payloadBody{
			&notifyPayload{protocolID: protocolIDESP, notificationType: notificationTypeRekeySA, spi: binary.BigEndian.AppendUint32(nil, tx.old.esp.inboundSPI)},
			&securityAssociationPayload{proposals: tx.offer},
			&noncePayload{nonce: tx.nonces.initiator},
		}
		if keyExchange := chain.keyExchangePayload(); keyExchange != nil {
			payloads = append(payloads, keyExchange)
		}
		payloads = append(payloads,
			&trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: tx.old.localSelectors},
			&trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: tx.old.peerSelectors},
		)
		return exchangeTypeCreateChildSA, payloads, nil
	case rekeyStepFollowup:
		if tx.lost {
			s.abandonChildRekey(tx)
			return 0, nil, nil
		}
		payloads, err := tx.chain.requestPayloads()
		if err != nil {
			return 0, nil, E.Cause(err, "create additional key exchange")
		}
		return exchangeTypeIKEFollowupKE, payloads, nil
	default:
		return exchangeTypeInformational, []payloadBody{&deletePayload{protocolID: protocolIDESP, spis: [][]byte{binary.BigEndian.AppendUint32(nil, tx.deleteTarget.esp.inboundSPI)}}}, nil
	}
}

func (tx *childRekeyTx) response(s *peerSession, sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error {
	payloads := inbound.message.payloads
	if tx.step == rekeyStepDelete {
		if slices.Contains(s.children.children, tx.deleteTarget) {
			s.drainChild(tx.deleteTarget, now+childSADeleteOverlap)
		}
		s.childRekey = nil
		return nil
	}
	notification := errorNotification(payloads)
	if notification != nil {
		return s.childRekeyRejected(tx, notification, now)
	}
	if tx.step == rekeyStepFollowup {
		_, err := tx.chain.acceptResponse(payloads)
		if err != nil {
			return E.Cause(err, "complete Child rekey additional key exchange")
		}
	} else {
		err := tx.acceptCreateResponse(inbound.message)
		if err != nil {
			return E.Cause(err, "verify Child rekey response")
		}
		if tx.peer != nil {
			err = s.resolveChildCollision(tx, tx.peer)
			if err != nil {
				return err
			}
		}
	}
	if !tx.chain.done() {
		if tx.lost {
			s.abandonChildRekey(tx)
			return nil
		}
		tx.step = rekeyStepFollowup
		s.enqueue(tx)
		return nil
	}
	return s.completeChildRekey(tx, now)
}

func (tx *childRekeyTx) acceptCreateResponse(message *ikeProtectedMessage) error {
	exchange, err := extractCreateChildSARekeyExchange(message.header, message.payloads)
	if err != nil {
		return err
	}
	if exchange.kind != rekeyExchangeKindChild {
		return E.New("response selected a different protocol")
	}
	selection, err := verifyESPProposalSelection(tx.offer, exchange.securityAssociation.proposals)
	if err != nil {
		return err
	}
	err = validateEquivalentRekeyTrafficSelectors(&trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: tx.old.localSelectors}, exchange.initiatorSelectors)
	if err == nil {
		err = validateEquivalentRekeyTrafficSelectors(&trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: tx.old.peerSelectors}, exchange.responderSelectors)
	}
	if err != nil {
		return E.Cause(err, "verify traffic selectors")
	}
	if selection.peerSPI == tx.old.esp.outboundSPI {
		return E.New("peer reused the SPI of the rekeyed Child SA")
	}
	err = tx.chain.acceptPrimary(selection.suite.keyExchanges, exchange.keyExchange, exchange.additionalKeyExchange)
	if err != nil {
		return err
	}
	tx.selection = selection
	tx.nonces.responder = exchange.nonce.nonce
	return nil
}

func (tx *childRekeyTx) failed(s *peerSession, sa *ikeSA, err error) error {
	if err != errIKESARemoved {
		return E.Cause(err, "rekey Child SA")
	}
	if tx.step == rekeyStepDelete {
		if slices.Contains(s.children.children, tx.deleteTarget) {
			s.drainChild(tx.deleteTarget, s.clock.now()+childSADeleteOverlap)
		}
		s.childRekey = nil
		return nil
	}
	s.abandonChildRekey(tx)
	return nil
}

func (s *peerSession) abandonChildRekey(tx *childRekeyTx) {
	s.releaseChildSPI(tx.inboundSPI)
	tx.inboundSPI = 0
	if tx.peer != nil {
		tx.peer.childRekey = nil
		tx.peer = nil
	}
	if s.childRekey == tx {
		s.childRekey = nil
	}
	s.dequeue(tx)
}

func (s *peerSession) childRekeyRejected(tx *childRekeyTx, notification *notifyPayload, now time.Duration) error {
	s.releaseChildSPI(tx.inboundSPI)
	tx.inboundSPI = 0
	if tx.peer != nil {
		tx.peer.childRekey = nil
		tx.peer = nil
	}
	if tx.step == rekeyStepCreate {
		switch notification.notificationType {
		case notificationTypeInvalidKEPayload:
			group := transformID(binary.BigEndian.Uint16(notification.data))
			if offersKeyExchange(tx.offer, group) && tx.groupRetries < rekeyGroupRetryLimit {
				tx.groupRetries++
				tx.preferred = group
				tx.sent = false
				s.enqueue(tx)
				return nil
			}
		case notificationTypeChildSANotFound:
			if s.children.active() != tx.old {
				s.childRekey = nil
				return nil
			}
		}
		if tx.old.esp.needsRekey() && notification.notificationType != notificationTypeTemporaryFailure {
			return E.New("Child SA rekey for exhausted sequence numbers failed with peer notification ", uint16(notification.notificationType))
		}
	}
	retryAt, err := s.rekeyRetryDelay(notification, tx.step, tx.old.hardAt, now)
	if err != nil {
		return E.Cause(err, "rekey Child SA")
	}
	s.childRekey = nil
	s.childRekeyRetryAt = retryAt
	return nil
}

func (s *peerSession) completeChildRekey(tx *childRekeyTx, now time.Duration) error {
	material := tx.chain.keyMaterial(tx.nonces.initiator, tx.nonces.responder)
	keys := deriveChildKeyMaterial(tx.sa.channel.keys, tx.selection.suite, material)
	child, err := s.newChildSA(keys, true, tx.inboundSPI, tx.selection.peerSPI, tx.old.localSelectors, tx.old.peerSelectors)
	if err != nil {
		return err
	}
	tx.inboundSPI = 0
	if tx.lost || s.children.active() != tx.old {
		s.drainChild(child, now+childSARekeyFallback)
		tx.deleteTarget = child
	} else {
		s.activateChild(child, now)
		s.followupFailures = 0
		tx.deleteTarget = tx.old
		s.logger.DebugContext(s.ctx, "Child SA rekeyed")
		s.notifyConfiguration(TunnelConfigurationEventPathMTU)
	}
	tx.peer = nil
	tx.step = rekeyStepDelete
	s.enqueue(tx)
	return nil
}

func (s *peerSession) resolveChildCollision(local *childRekeyTx, peer *peerRekeyTx) error {
	localWins, err := resolveCollision(local.nonces, peer.nonces)
	if err != nil {
		return err
	}
	local.peer = nil
	peer.childRekey = nil
	local.lost = !localWins
	peer.redundant = localWins
	if !localWins {
		return nil
	}
	if s.peerRekey == peer {
		s.dropPeerRekey()
	}
	if peer.child != nil {
		peer.child.redundant = true
	}
	return nil
}

func (tx *ikeRekeyTx) priority() exchangePriority {
	if tx.step == rekeyStepDelete {
		return exchangePriorityDelete
	}
	return exchangePriorityRekey
}

func (tx *ikeRekeyTx) target() *ikeSA {
	switch tx.step {
	case rekeyStepFollowup:
		return tx.sa
	case rekeyStepDelete:
		return tx.deleteTarget
	default:
		return nil
	}
}

func (tx *ikeRekeyTx) request(s *peerSession, sa *ikeSA, now time.Duration) (exchangeType, []payloadBody, error) {
	switch tx.step {
	case rekeyStepCreate:
		tx.sa = sa
		tx.sent = true
		tx.localSPI = s.allocateIKESPI()
		tx.offer = s.policy.ikeOffer(tx.localSPI)
		preferred := tx.preferred
		if preferred == transformIDKeyExchangeNone {
			preferred = sa.channel.keys.suite.keyExchanges.primary
		}
		chain, err := newKEMChainInitiator(offeredKeyExchange(tx.offer, preferred), true)
		if err != nil {
			return 0, nil, E.Cause(err, "create IKE rekey key exchange")
		}
		tx.chain = chain
		tx.nonces = rekeyNonces{initiator: generateIKENonce()}
		payloads := []payloadBody{
			&securityAssociationPayload{proposals: tx.offer},
			&noncePayload{nonce: tx.nonces.initiator},
		}
		if keyExchange := chain.keyExchangePayload(); keyExchange != nil {
			payloads = append(payloads, keyExchange)
		}
		return exchangeTypeCreateChildSA, payloads, nil
	case rekeyStepFollowup:
		if tx.lost {
			s.abandonIKERekey(tx)
			return 0, nil, nil
		}
		payloads, err := tx.chain.requestPayloads()
		if err != nil {
			return 0, nil, E.Cause(err, "create additional key exchange")
		}
		return exchangeTypeIKEFollowupKE, payloads, nil
	default:
		return exchangeTypeInformational, []payloadBody{&deletePayload{protocolID: protocolIDIKE}}, nil
	}
}

func (tx *ikeRekeyTx) response(s *peerSession, sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error {
	payloads := inbound.message.payloads
	if tx.step == rekeyStepDelete {
		s.ikeRekey = nil
		return s.removeIKESA(tx.deleteTarget)
	}
	notification := errorNotification(payloads)
	if notification != nil {
		return s.ikeRekeyRejected(tx, notification, now)
	}
	if tx.step == rekeyStepFollowup {
		_, err := tx.chain.acceptResponse(payloads)
		if err != nil {
			return E.Cause(err, "complete IKE rekey additional key exchange")
		}
	} else {
		err := tx.acceptCreateResponse(inbound.message)
		if err != nil {
			return E.Cause(err, "verify IKE rekey response")
		}
		if tx.peer != nil {
			err = s.resolveIKECollision(tx, tx.peer, now)
			if err != nil {
				return err
			}
		}
	}
	if !tx.chain.done() {
		if tx.lost {
			s.abandonIKERekey(tx)
			return nil
		}
		tx.step = rekeyStepFollowup
		s.enqueue(tx)
		return nil
	}
	return s.completeIKERekey(tx, now)
}

func (tx *ikeRekeyTx) acceptCreateResponse(message *ikeProtectedMessage) error {
	exchange, err := extractCreateChildSARekeyExchange(message.header, message.payloads)
	if err != nil {
		return err
	}
	if exchange.kind != rekeyExchangeKindIKE {
		return E.New("response selected a different protocol")
	}
	selection, err := verifyIKEProposalSelection(tx.offer, exchange.securityAssociation.proposals)
	if err != nil {
		return err
	}
	if selection.peerSPI == 0 || selection.peerSPI == tx.sa.channel.remoteSPI() {
		return E.New("peer did not select a new IKE SPI")
	}
	err = tx.chain.acceptPrimary(selection.suite.keyExchanges, exchange.keyExchange, exchange.additionalKeyExchange)
	if err != nil {
		return err
	}
	tx.selection = selection
	tx.nonces.responder = exchange.nonce.nonce
	return nil
}

func (tx *ikeRekeyTx) failed(s *peerSession, sa *ikeSA, err error) error {
	if tx.step == rekeyStepDelete {
		s.ikeRekey = nil
		if err == errIKESARemoved {
			return nil
		}
		s.logger.DebugContext(s.ctx, "delete rekeyed IKE SA: ", err)
		return s.removeIKESA(tx.deleteTarget)
	}
	if err != errIKESARemoved {
		return E.Cause(err, "rekey IKE SA")
	}
	s.abandonIKERekey(tx)
	return nil
}

func (s *peerSession) abandonIKERekey(tx *ikeRekeyTx) {
	s.releaseIKESPI(tx.localSPI)
	tx.localSPI = 0
	if tx.peer != nil {
		tx.peer.ikeRekey = nil
		tx.peer = nil
	}
	if s.ikeRekey == tx {
		s.ikeRekey = nil
	}
	s.dequeue(tx)
}

func (s *peerSession) ikeRekeyRejected(tx *ikeRekeyTx, notification *notifyPayload, now time.Duration) error {
	s.releaseIKESPI(tx.localSPI)
	tx.localSPI = 0
	if tx.peer != nil {
		tx.peer.ikeRekey = nil
		tx.peer = nil
	}
	if tx.step == rekeyStepCreate && notification.notificationType == notificationTypeInvalidKEPayload {
		group := transformID(binary.BigEndian.Uint16(notification.data))
		if offersKeyExchange(tx.offer, group) && tx.groupRetries < rekeyGroupRetryLimit {
			tx.groupRetries++
			tx.preferred = group
			tx.sent = false
			s.enqueue(tx)
			return nil
		}
	}
	retryAt, err := s.rekeyRetryDelay(notification, tx.step, s.ike.hardAt, now)
	if err != nil {
		return E.Cause(err, "rekey IKE SA")
	}
	s.ikeRekey = nil
	s.ikeRekeyRetryAt = retryAt
	return nil
}

func (s *peerSession) newRekeyedChannel(old *ikeChannel, suite ikeCryptoSuite, nonces rekeyNonces, material []byte, initiatorSPI uint64, responderSPI uint64, originalInitiator bool) (*ikeChannel, error) {
	oldKeys := old.keys
	keys := expandIKEKeyMaterial(suite, cryptoPRF(oldKeys.suite.pseudorandom, oldKeys.skD, material), nonces.initiator, nonces.responder, initiatorSPI, responderSPI)
	return newIKEChannel(ikeChannelOptions{
		initiatorSPI:         initiatorSPI,
		responderSPI:         responderSPI,
		originalInitiator:    originalInitiator,
		keys:                 keys,
		fragmentation:        old.fragmentation,
		path:                 old.path,
		retransmissionDelays: s.runtime.retransmissionDelays,
		onWriteError:         s.logWriteError,
	})
}

func (s *peerSession) completeIKERekey(tx *ikeRekeyTx, now time.Duration) error {
	material := tx.chain.keyMaterial(tx.nonces.initiator, tx.nonces.responder)
	channel, err := s.newRekeyedChannel(tx.sa.channel, tx.selection.suite, tx.nonces, material, tx.localSPI, tx.selection.peerSPI, true)
	if err != nil {
		return E.Cause(err, "create rekeyed IKE SA")
	}
	tx.localSPI = 0
	sa := s.newIKESA(channel, now)
	if tx.lost || s.ike != tx.sa {
		s.retireIKESA(sa, now+ikeSARekeyFallback)
		tx.deleteTarget = sa
	} else {
		s.installIKESA(sa, now)
		tx.deleteTarget = tx.sa
	}
	tx.peer = nil
	tx.step = rekeyStepDelete
	s.enqueue(tx)
	return nil
}

func (s *peerSession) resolveIKECollision(local *ikeRekeyTx, peer *peerRekeyTx, now time.Duration) error {
	localWins, err := resolveCollision(local.nonces, peer.nonces)
	if err != nil {
		return err
	}
	local.peer = nil
	peer.ikeRekey = nil
	local.lost = !localWins
	peer.redundant = localWins
	if s.peerRekey == peer {
		if localWins {
			s.dropPeerRekey()
		}
		return nil
	}
	if peer.ike == nil || s.stagedIKE != peer.ike {
		return nil
	}
	s.stagedIKE = nil
	if localWins {
		s.retireIKESA(peer.ike, now+ikeSARekeyFallback)
	} else {
		s.installIKESA(peer.ike, now)
	}
	return nil
}

func (s *peerSession) handleCreateChildSARequest(sa *ikeSA, message *ikeProtectedMessage, now time.Duration) ([]payloadBody, func() error, error) {
	if sa != s.ike {
		return notificationPayloads(notificationTypeTemporaryFailure), nil, nil
	}
	exchange, err := extractCreateChildSARekeyExchange(message.header, message.payloads)
	if err != nil {
		if err == errAdditionalChildSAUnsupported {
			return notificationPayloads(notificationTypeNoAdditionalSAs), nil, nil
		}
		s.logger.DebugContext(s.ctx, "reject CREATE_CHILD_SA request: ", err)
		return notificationPayloads(notificationTypeInvalidSyntax), nil, nil
	}
	if s.peerRekey != nil || s.stagedIKE != nil {
		return notificationPayloads(notificationTypeTemporaryFailure), nil, nil
	}
	if exchange.kind == rekeyExchangeKindIKE {
		return s.respondIKERekey(sa, exchange, now)
	}
	return s.respondChildRekey(sa, exchange, now)
}

func peerKeyExchangeMethod(exchange *createChildSARekeyExchange) transformID {
	if exchange.keyExchange == nil {
		return transformIDKeyExchangeNone
	}
	return transformID(exchange.keyExchange.diffieHellmanGroup)
}

func selectionFailure(err error) []payloadBody {
	if invalidKeyExchange, isInvalidKeyExchange := E.Cast[*invalidKeyExchangeError](err); isInvalidKeyExchange {
		return []payloadBody{buildInvalidKeyExchangeNotification(invalidKeyExchange.group)}
	}
	return notificationPayloads(notificationTypeNoProposalChosen)
}

func (s *peerSession) respondChildRekey(sa *ikeSA, exchange *createChildSARekeyExchange, now time.Duration) ([]payloadBody, func() error, error) {
	spi := binary.BigEndian.Uint32(exchange.rekeyNotification.spi)
	old := s.children.active()
	if old == nil || old.esp.outboundSPI != spi {
		if s.children.byOutboundSPI(spi) != nil {
			return notificationPayloads(notificationTypeTemporaryFailure), nil, nil
		}
		return []payloadBody{&notifyPayload{protocolID: protocolIDESP, notificationType: notificationTypeChildSANotFound, spi: exchange.rekeyNotification.spi}}, nil, nil
	}
	if s.ikeRekey != nil && s.ikeRekey.sent && s.ikeRekey.step != rekeyStepDelete {
		return notificationPayloads(notificationTypeTemporaryFailure), nil, nil
	}
	local := s.childRekey
	if local != nil && !local.sent {
		s.abandonChildRekey(local)
		local = nil
	}
	if local != nil && (local.step == rekeyStepDelete || local.old != old) {
		local = nil
	}
	inboundSPI := s.allocateChildSPI()
	selection, err := s.policy.selectESP(exchange.securityAssociation.proposals, peerKeyExchangeMethod(exchange), inboundSPI)
	if err != nil || selection.peerSPI == old.esp.outboundSPI {
		s.releaseChildSPI(inboundSPI)
		if err == nil {
			err = E.New("peer reused the SPI of the rekeyed Child SA")
		}
		s.logger.DebugContext(s.ctx, "reject Child SA rekey: ", err)
		return selectionFailure(err), nil, nil
	}
	initiatorSelectors := &trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: old.peerSelectors}
	responderSelectors := &trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: old.localSelectors}
	err = validateTrafficSelectorSelection(exchange.initiatorSelectors, initiatorSelectors)
	if err == nil {
		err = validateTrafficSelectorSelection(exchange.responderSelectors, responderSelectors)
	}
	if err != nil {
		s.releaseChildSPI(inboundSPI)
		s.logger.DebugContext(s.ctx, "reject Child SA rekey traffic selectors: ", err)
		return notificationPayloads(notificationTypeTrafficSelectorsUnacceptable), nil, nil
	}
	chain, keyExchange, err := newKEMChainResponder(selection.suite.keyExchanges, exchange.keyExchange, true)
	if err != nil {
		s.releaseChildSPI(inboundSPI)
		s.logger.DebugContext(s.ctx, "reject Child SA rekey key exchange: ", err)
		return notificationPayloads(notificationTypeNoProposalChosen), nil, nil
	}
	tx := &peerRekeyTx{
		kind:           rekeyExchangeKindChild,
		sa:             sa,
		old:            old,
		chain:          chain,
		nonces:         rekeyNonces{initiator: exchange.nonce.nonce, responder: generateIKENonce()},
		childSelection: selection,
		inboundSPI:     inboundSPI,
		deadline:       now + s.runtime.requestTimeout,
	}
	payloads := []payloadBody{
		&securityAssociationPayload{proposals: []proposal{selection.proposal}},
		&noncePayload{nonce: tx.nonces.responder},
	}
	if keyExchange != nil {
		payloads = append(payloads, keyExchange)
	}
	payloads = append(payloads, initiatorSelectors, responderSelectors)
	if link := chain.linkNotification(); link != nil {
		payloads = append(payloads, link)
	}
	if local != nil {
		local.peer = tx
		tx.childRekey = local
		if local.nonces.responder != nil {
			err = s.resolveChildCollision(local, tx)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return payloads, func() error {
		if !chain.done() {
			if !tx.redundant || tx.childRekey != nil {
				s.peerRekey = tx
			} else {
				s.releaseChildSPI(tx.inboundSPI)
				tx.inboundSPI = 0
			}
			return nil
		}
		return s.completePeerRekey(tx, now)
	}, nil
}

func (s *peerSession) respondIKERekey(sa *ikeSA, exchange *createChildSARekeyExchange, now time.Duration) ([]payloadBody, func() error, error) {
	if s.childRekey != nil && s.childRekey.sent && s.childRekey.step != rekeyStepDelete {
		return notificationPayloads(notificationTypeTemporaryFailure), nil, nil
	}
	local := s.ikeRekey
	if local != nil && !local.sent {
		s.abandonIKERekey(local)
		local = nil
	}
	if local != nil && local.step == rekeyStepDelete {
		local = nil
	}
	localSPI := s.allocateIKESPI()
	selection, err := s.policy.selectIKE(exchange.securityAssociation.proposals, peerKeyExchangeMethod(exchange), true, localSPI)
	if err != nil || selection.peerSPI == sa.channel.remoteSPI() {
		s.releaseIKESPI(localSPI)
		if err == nil {
			err = E.New("peer reused the SPI of the rekeyed IKE SA")
		}
		s.logger.DebugContext(s.ctx, "reject IKE SA rekey: ", err)
		return selectionFailure(err), nil, nil
	}
	chain, keyExchange, err := newKEMChainResponder(selection.suite.keyExchanges, exchange.keyExchange, true)
	if err != nil {
		s.releaseIKESPI(localSPI)
		s.logger.DebugContext(s.ctx, "reject IKE SA rekey key exchange: ", err)
		return notificationPayloads(notificationTypeNoProposalChosen), nil, nil
	}
	tx := &peerRekeyTx{
		kind:         rekeyExchangeKindIKE,
		sa:           sa,
		chain:        chain,
		nonces:       rekeyNonces{initiator: exchange.nonce.nonce, responder: generateIKENonce()},
		ikeSelection: selection,
		localSPI:     localSPI,
		deadline:     now + s.runtime.requestTimeout,
	}
	payloads := []payloadBody{
		&securityAssociationPayload{proposals: []proposal{selection.proposal}},
		&noncePayload{nonce: tx.nonces.responder},
	}
	if keyExchange != nil {
		payloads = append(payloads, keyExchange)
	}
	if link := chain.linkNotification(); link != nil {
		payloads = append(payloads, link)
	}
	if local != nil {
		local.peer = tx
		tx.ikeRekey = local
		if local.nonces.responder != nil {
			err = s.resolveIKECollision(local, tx, now)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return payloads, func() error {
		if !chain.done() {
			if !tx.redundant || tx.ikeRekey != nil {
				s.peerRekey = tx
			} else {
				s.releaseIKESPI(tx.localSPI)
				tx.localSPI = 0
			}
			return nil
		}
		return s.completePeerRekey(tx, now)
	}, nil
}

func (s *peerSession) handleFollowupRequest(sa *ikeSA, message *ikeProtectedMessage, now time.Duration) ([]payloadBody, func() error, error) {
	tx := s.peerRekey
	if tx == nil || tx.sa != sa || !tx.chain.matchesFollowup(message.payloads) {
		return notificationPayloads(notificationTypeStateNotFound), nil, nil
	}
	payloads, _, err := tx.chain.handleRequest(message.payloads)
	if err != nil {
		s.logger.DebugContext(s.ctx, "reject IKE_FOLLOWUP_KE request: ", err)
		s.dropPeerRekey()
		return notificationPayloads(notificationTypeInvalidSyntax), nil, nil
	}
	tx.deadline = now + s.runtime.requestTimeout
	if !tx.chain.done() {
		return payloads, nil, nil
	}
	s.peerRekey = nil
	return payloads, func() error {
		return s.completePeerRekey(tx, now)
	}, nil
}

func (s *peerSession) dropPeerRekey() {
	tx := s.peerRekey
	s.peerRekey = nil
	s.releaseChildSPI(tx.inboundSPI)
	s.releaseIKESPI(tx.localSPI)
	tx.inboundSPI, tx.localSPI = 0, 0
	if tx.childRekey != nil {
		tx.childRekey.peer = nil
		tx.childRekey = nil
	}
	if tx.ikeRekey != nil {
		tx.ikeRekey.peer = nil
		tx.ikeRekey = nil
	}
}

func (s *peerSession) completePeerRekey(tx *peerRekeyTx, now time.Duration) error {
	material := tx.chain.keyMaterial(tx.nonces.initiator, tx.nonces.responder)
	if tx.kind == rekeyExchangeKindChild {
		keys := deriveChildKeyMaterial(tx.sa.channel.keys, tx.childSelection.suite, material)
		child, err := s.newChildSA(keys, false, tx.inboundSPI, tx.childSelection.peerSPI, tx.old.localSelectors, tx.old.peerSelectors)
		if err != nil {
			return err
		}
		tx.inboundSPI = 0
		tx.child = child
		s.stageChild(child, tx.redundant, now)
		return nil
	}
	channel, err := s.newRekeyedChannel(tx.sa.channel, tx.ikeSelection.suite, tx.nonces, material, tx.ikeSelection.peerSPI, tx.localSPI, false)
	if err != nil {
		return E.Cause(err, "create rekeyed IKE SA")
	}
	tx.localSPI = 0
	sa := s.newIKESA(channel, now)
	tx.ike = sa
	switch {
	case tx.ikeRekey != nil:
		s.ikeSAs = append(s.ikeSAs, sa)
		s.stagedIKE = sa
	case tx.redundant:
		s.retireIKESA(sa, now+ikeSARekeyFallback)
	default:
		s.installIKESA(sa, now)
	}
	return nil
}
