package ikev2

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type localOperationKind uint8

const (
	localOperationDPD localOperationKind = iota + 1
	localOperationChildRekey
	localOperationIKERekey
	localOperationMOBIKE
	localOperationRRC
)

type localOperationStage uint8

const (
	localOperationRequest localOperationStage = iota
	localOperationFollowup
	localOperationDelete
)

type localOperation struct {
	kind               localOperationKind
	stage              localOperationStage
	owner              *ikeSA
	secrets            *rekeyExchangeSecrets
	proposals          []proposal
	keySeed            rekeyKeySeed
	followup           *followupKEInitiator
	childSuite         childCryptoSuite
	childDiffieHellman transformID
	oldChild           *childSA
	inboundSPI         uint32
	peerInboundSPI     uint32
	ikeSuite           ikeCryptoSuite
	initiatorSPI       uint64
	responderSPI       uint64
	peerChild          *childSA
	peerIKE            *ikeSA
	peerPending        *peerRekey
	peerLowestNonce    []byte
	peerDeleted        bool
	oldDeleted         bool
	adopted            bool
	localCollisionWon  bool
	path               ikePath
	cookie2            []byte
	rrcProbedCurrent   bool
	rrcHasFreshInbound bool
	rrcAwaitingInbound bool
	rrcSwitches        int
}

type peerRekey struct {
	kind           rekeyExchangeKind
	owner          *ikeSA
	followup       *followupKEResponder
	keySeed        rekeyKeySeed
	childSuite     childCryptoSuite
	diffieHellman  transformID
	inboundSPI     uint32
	peerInboundSPI uint32
	ikeSuite       ikeCryptoSuite
	initiatorSPI   uint64
	responderSPI   uint64
	collision      *localOperation
}

func newRekeyedIKESA(old *ikeSA, suite ikeCryptoSuite, keySeed rekeyKeySeed, initiatorSPI uint64, responderSPI uint64, localIsInitiator bool) (*ikeSA, error) {
	skeyseed := cryptoPRF(old.keys.suite.pseudorandom, old.keys.skD, keySeed.material())
	keys := expandIKEKeyMaterial(suite, skeyseed, keySeed.initiatorNonce, keySeed.responderNonce, initiatorSPI, responderSPI)
	return newIKESA(initiatorSPI, responderSPI, localIsInitiator, keys, old.fragmentation)
}

func (s *ikeSession) startChildRekey() error {
	child := s.child
	operation := &localOperation{
		kind:               localOperationChildRekey,
		owner:              s.ike,
		oldChild:           child,
		childSuite:         child.suite,
		childDiffieHellman: child.diffieHellman,
		inboundSPI:         s.allocateChildSPI(),
	}
	var additional []transform
	group := child.diffieHellman
	if group == 0 && !s.childRekeyWithoutPFS {
		group = s.childRekeyGroup
		if group == 0 {
			group = s.ike.keys.suite.diffieHellman
		}
	}
	if group != 0 {
		additional = cryptoRekeyAdditionalKeyExchangeTransforms(s.ike.keys.suite.additionalKeyExchange, s.postQuantum)
	}
	operation.proposals = buildChildRekeyProposals(child.suite, operation.inboundSPI, group, additional)
	if child.diffieHellman == 0 && group != 0 {
		preferred := &operation.proposals[0]
		preferred.transforms = append(rekeyTransformsWithoutDH(preferred.transforms), cryptoDiffieHellmanTransforms()...)
		withoutPFS := buildChildRekeyProposals(child.suite, operation.inboundSPI, 0, additional)[0]
		withoutPFS.number = 2
		operation.proposals = append(operation.proposals, withoutPFS)
	}
	secrets, err := newRekeyExchangeSecrets(group, generateIKENonce())
	if err != nil {
		s.releaseChildSPI(operation.inboundSPI)
		return err
	}
	operation.secrets = secrets
	payloads := append([]payloadBody{&securityAssociationPayload{proposals: operation.proposals}}, secrets.payloads()...)
	payloads = append(payloads,
		&trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: child.localSelectors},
		&trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: child.peerSelectors},
		&notifyPayload{protocolID: protocolIDESP, notificationType: notificationTypeRekeySA, spi: binary.BigEndian.AppendUint32(nil, child.esp.inboundSPI)},
	)
	s.operation = operation
	_, err = s.sendRequest(s.ike, exchangeTypeCreateChildSA, payloads)
	return err
}

func (s *ikeSession) startIKERekey() error {
	operation := &localOperation{kind: localOperationIKERekey, owner: s.ike, initiatorSPI: s.allocateIKESPI()}
	additional := cryptoRekeyAdditionalKeyExchangeTransforms(s.ike.keys.suite.additionalKeyExchange, s.postQuantum)
	offer := buildExactIKERekeyProposal(s.ike.keys.suite, additional)
	offer.spi = binary.BigEndian.AppendUint64(nil, operation.initiatorSPI)
	operation.proposals = []proposal{offer}
	secrets, err := newRekeyExchangeSecrets(s.ike.keys.suite.diffieHellman, generateIKENonce())
	if err != nil {
		s.releaseIKESPI(operation.initiatorSPI)
		return err
	}
	operation.secrets = secrets
	s.operation = operation
	_, err = s.sendRequest(s.ike, exchangeTypeCreateChildSA, append([]payloadBody{&securityAssociationPayload{proposals: operation.proposals}}, secrets.payloads()...))
	return err
}

func (s *ikeSession) releaseOperationSPIs(operation *localOperation) {
	if operation.inboundSPI != 0 {
		s.releaseChildSPI(operation.inboundSPI)
	}
	if operation.initiatorSPI != 0 {
		s.releaseIKESPI(operation.initiatorSPI)
	}
}

func (s *ikeSession) handleRekeyResponse(operation *localOperation, message *ikeProtectedMessage) error {
	if operation.stage == localOperationDelete {
		s.finishDelete(operation)
		return nil
	}
	notification := errorNotification(message.payloads)
	if operation.adopted {
		if notification != nil {
			s.releaseOperationSPIs(operation)
			s.operation = nil
			return nil
		}
		operation.stage = localOperationDelete
		_, err := s.sendRequest(operation.owner, exchangeTypeInformational, []payloadBody{
			&deletePayload{protocolID: protocolIDESP, spis: [][]byte{binary.BigEndian.AppendUint32(nil, operation.inboundSPI)}},
		})
		return err
	}
	if notification != nil {
		return s.handleRekeyErrorNotification(operation, notification)
	}
	if operation.stage == localOperationFollowup {
		completed, err := operation.followup.acceptResponse(message.payloads)
		if err != nil {
			return err
		}
		if !completed {
			return s.sendFollowup(operation)
		}
		operation.keySeed.additionalSecrets = operation.followup.sharedSecrets
		return s.completeRekey(operation)
	}
	exchange, err := extractCreateChildSARekeyExchange(message.header, message.payloads)
	if err != nil {
		return err
	}
	var additional []additionalKeyExchange
	if operation.kind == localOperationChildRekey {
		if exchange.kind != rekeyExchangeKindChild {
			return E.New("Child rekey response selected a different protocol")
		}
		localKeyExchange := operation.secrets.keyExchange
		if exchange.keyExchange == nil {
			localKeyExchange = nil
		}
		selection, selectionError := verifyChildRekeyProposalSelection(operation.proposals, exchange.securityAssociation.proposals, operation.childSuite, localKeyExchange, exchange.keyExchange)
		if selectionError != nil {
			return selectionError
		}
		offeredInitiator := &trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: operation.oldChild.localSelectors}
		offeredResponder := &trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: operation.oldChild.peerSelectors}
		err = validateEquivalentRekeyTrafficSelectors(offeredInitiator, exchange.initiatorSelectors)
		if err == nil {
			err = validateEquivalentRekeyTrafficSelectors(offeredResponder, exchange.responderSelectors)
		}
		if err != nil {
			return E.Cause(err, "verify Child rekey traffic selectors")
		}
		if selection.peerInboundSPI == operation.oldChild.esp.outboundSPI {
			return E.New("Child rekey response reused its old SPI")
		}
		operation.peerInboundSPI = selection.peerInboundSPI
		operation.childDiffieHellman = selection.diffieHellman
		if selection.diffieHellman == 0 {
			operation.secrets.keyExchange = nil
		}
		additional = selection.additional
	} else {
		if exchange.kind != rekeyExchangeKindIKE {
			return E.New("IKE rekey response selected a different protocol")
		}
		selection, responderSPI, selectionError := verifyIKERekeyProposalSelection(operation.proposals, exchange.securityAssociation.proposals, operation.secrets.keyExchange, exchange.keyExchange)
		if selectionError != nil {
			return selectionError
		}
		if rekeyComparableIKESuite(selection.suite) != rekeyComparableIKESuite(operation.owner.keys.suite) || responderSPI == operation.owner.responderSPI {
			return E.New("IKE rekey response changed the crypto policy or reused its old SPI")
		}
		operation.ikeSuite = selection.suite
		operation.responderSPI = responderSPI
		additional = selection.additional
	}
	operation.keySeed, err = operation.secrets.complete(exchange.nonce, exchange.keyExchange, true)
	if err != nil {
		return err
	}
	if len(operation.peerLowestNonce) != 0 {
		comparison := bytes.Compare(lowerRekeyNonce(operation.secrets.nonce, exchange.nonce.nonce), operation.peerLowestNonce)
		if comparison == 0 {
			return E.New("rekey collision has equal lowest nonces")
		}
		operation.localCollisionWon = comparison > 0
		if operation.peerDeleted && !operation.localCollisionWon {
			return E.New("peer deleted the surviving rekey collision candidate")
		}
	}
	if len(additional) == 0 && exchange.additionalKeyExchange != nil {
		return E.New("rekey response unexpectedly linked an additional key exchange")
	}
	if len(additional) != 0 {
		if exchange.additionalKeyExchange == nil {
			return E.New("rekey response is missing the ADDITIONAL_KEY_EXCHANGE notification")
		}
		operation.followup = &followupKEInitiator{remaining: additional, link: exchange.additionalKeyExchange.data}
	}
	if len(operation.peerLowestNonce) != 0 {
		if !operation.localCollisionWon && operation.followup != nil {
			return s.adoptPeerRekey(operation)
		}
		if operation.localCollisionWon && operation.peerPending != nil {
			if s.peerRekey == operation.peerPending {
				s.releasePeerRekey()
			}
			operation.peerPending = nil
		}
	}
	if operation.followup != nil {
		operation.stage = localOperationFollowup
		return s.sendFollowup(operation)
	}
	return s.completeRekey(operation)
}

func (s *ikeSession) handleRekeyErrorNotification(operation *localOperation, notification *notifyPayload) error {
	if notification.notificationType == notificationTypeInvalidKEPayload && operation.kind == localOperationChildRekey &&
		operation.stage == localOperationRequest && operation.peerChild == nil {
		if len(notification.data) != 2 || s.childRekeyRetries >= rekeyGroupRetryLimit {
			return E.New("Child rekey received an invalid or repeated DH retry")
		}
		group := transformID(binary.BigEndian.Uint16(notification.data))
		offeredWithoutPFS := operation.secrets.keyExchange == nil && operation.oldChild.diffieHellman == 0
		if !cryptoDiffieHellmanAllowed(group) || operation.secrets.keyExchange != nil && operation.secrets.keyExchange.group == group ||
			!offeredWithoutPFS && !slices.ContainsFunc(operation.proposals, func(offered proposal) bool {
				return proposalHasTransform(offered.transforms, transformTypeDiffieHellman, group)
			}) {
			return E.New("Child rekey peer requested an unavailable DH group")
		}
		s.childRekeyRetries++
		s.childRekeyGroup = group
		s.childRekeyWithoutPFS = false
		s.releaseOperationSPIs(operation)
		s.operation = nil
		return nil
	}
	if notification.notificationType == notificationTypeChildSANotFound && operation.kind == localOperationChildRekey &&
		operation.stage == localOperationRequest && operation.oldChild != s.child {
		s.releaseOperationSPIs(operation)
		s.operation = nil
		return nil
	}
	delay := s.runtime.retransmissionDelays[0]
	retryAt := time.Now().Add(delay + rand.N(delay))
	switch {
	case notification.notificationType == notificationTypeTemporaryFailure:
	case notification.notificationType == notificationTypeStateNotFound && operation.stage == localOperationFollowup:
		s.followupFailures++
		if s.followupFailures >= followupFailureLimit {
			return E.New("additional key exchange retry limit exceeded")
		}
	case operation.stage != localOperationRequest:
		return E.Extend(errNegotiationFailed, "rekey failed with peer notification ", uint16(notification.notificationType))
	case operation.kind == localOperationChildRekey && operation.oldChild.diffieHellman == 0 && operation.secrets.keyExchange != nil:
		s.logger.DebugContext(s.ctx, "peer rejected Child SA rekey with PFS, notification ", uint16(notification.notificationType), ", retrying without PFS")
		s.childRekeyWithoutPFS = true
		retryAt = time.Time{}
	case operation.kind == localOperationChildRekey && operation.oldChild.esp.needsRekey():
		return E.Extend(errNegotiationFailed, "Child SA rekey for exhausted sequence numbers failed with peer notification ", uint16(notification.notificationType))
	default:
		hardLifetime := s.ike.hardLifetime
		if operation.kind == localOperationChildRekey {
			hardLifetime = operation.oldChild.hardLifetime
			s.childRekeyWithoutPFS = false
		}
		delay = max(time.Until(hardLifetime)/2, delay)
		retryAt = time.Now().Add(delay)
		s.logger.WarnContext(s.ctx, "peer rejected rekey, notification ", uint16(notification.notificationType), ", retrying in ", delay.Round(time.Second))
	}
	if operation.stage == localOperationRequest && len(operation.peerLowestNonce) != 0 {
		return s.adoptPeerRekey(operation)
	}
	s.releaseOperationSPIs(operation)
	s.operation = nil
	if operation.kind == localOperationChildRekey {
		s.childRekeyRetryAt = retryAt
	} else {
		s.ikeRekeyRetryAt = retryAt
	}
	return nil
}

func (s *ikeSession) sendFollowup(operation *localOperation) error {
	payloads, err := operation.followup.requestPayloads()
	if err != nil {
		return err
	}
	_, err = s.sendRequest(operation.owner, exchangeTypeIKEFollowupKE, payloads)
	return err
}

func (s *ikeSession) completeRekey(operation *localOperation) error {
	lostCollision := len(operation.peerLowestNonce) != 0 && !operation.localCollisionWon
	var payloads []payloadBody
	deleteAlreadyHandled := false
	if operation.kind == localOperationChildRekey {
		child, err := s.newChildSA(operation.owner.keys, operation.childSuite, operation.childDiffieHellman, operation.keySeed.material(), true,
			operation.inboundSPI, operation.peerInboundSPI, operation.oldChild.localSelectors, operation.oldChild.peerSelectors)
		if err != nil {
			return err
		}
		winner := child
		deleteChild := operation.oldChild
		if lostCollision {
			winner = operation.peerChild
			deleteChild = child
			child.retireAt = time.Now().Add(childSARekeyFallback)
			s.retiredChildren = append(s.retiredChildren, child)
		}
		if winner != nil {
			if lostCollision && !operation.oldDeleted {
				s.previousOutbound = s.child
			}
			s.installChild(winner)
			err = s.applyTunnelConfiguration(uint32(s.mtu))
			if err != nil {
				return err
			}
		}
		if operation.oldDeleted {
			s.retireChildAfterDelete(operation.oldChild)
			deleteAlreadyHandled = deleteChild == operation.oldChild
		}
		operation.oldChild = deleteChild
		operation.inboundSPI = 0
		payloads = []payloadBody{&deletePayload{protocolID: protocolIDESP, spis: [][]byte{binary.BigEndian.AppendUint32(nil, deleteChild.esp.inboundSPI)}}}
	} else {
		sa, err := newRekeyedIKESA(operation.owner, operation.ikeSuite, operation.keySeed, operation.initiatorSPI, operation.responderSPI, true)
		if err != nil {
			return err
		}
		operation.initiatorSPI = 0
		winner := sa
		oldOwner := operation.owner
		if lostCollision {
			winner = operation.peerIKE
			sa.retireAt = time.Now().Add(ikeSARekeyFallback)
			s.retiredIKE = append(s.retiredIKE, sa)
			operation.owner = sa
		}
		if winner != nil {
			s.installIKE(winner)
		}
		if operation.oldDeleted {
			oldOwner.retireAt = time.Now().Add(ikeSADeleteGrace)
			deleteAlreadyHandled = operation.owner == oldOwner
		}
		payloads = []payloadBody{&deletePayload{protocolID: protocolIDIKE}}
	}
	if deleteAlreadyHandled {
		s.operation = nil
		return nil
	}
	operation.stage = localOperationDelete
	_, err := s.sendRequest(operation.owner, exchangeTypeInformational, payloads)
	return err
}

func (s *ikeSession) finishDelete(operation *localOperation) {
	operation.owner.pending = nil
	if operation.kind == localOperationIKERekey {
		operation.owner.retireAt = time.Now()
	} else {
		s.retireChildAfterDelete(operation.oldChild)
	}
	s.releaseOperationSPIs(operation)
	s.operation = nil
}

func (s *ikeSession) adoptPeerRekey(operation *localOperation) error {
	if operation.peerDeleted {
		return E.New("peer deleted the surviving rekey collision candidate")
	}
	operation.owner.pending = nil
	s.releaseOperationSPIs(operation)
	if operation.peerIKE != nil {
		s.installIKE(operation.peerIKE)
		if operation.oldDeleted {
			operation.owner.retireAt = time.Now().Add(ikeSADeleteGrace)
		}
	} else if operation.peerChild != nil {
		s.installChild(operation.peerChild)
		if operation.oldDeleted {
			s.retireChildAfterDelete(operation.oldChild)
		}
		err := s.applyTunnelConfiguration(uint32(s.mtu))
		if err != nil {
			s.operation = nil
			return err
		}
	}
	s.operation = nil
	return nil
}

func (s *ikeSession) rekeyCollision(kind rekeyExchangeKind) *localOperation {
	operation := s.operation
	if operation == nil || operation.owner != s.ike || operation.stage != localOperationRequest ||
		operation.peerIKE != nil || operation.peerChild != nil || operation.peerPending != nil {
		return nil
	}
	if kind == rekeyExchangeKindChild && operation.kind == localOperationChildRekey && operation.oldChild == s.child ||
		kind == rekeyExchangeKindIKE && operation.kind == localOperationIKERekey {
		return operation
	}
	return nil
}

func (s *ikeSession) releasePeerRekey() {
	pending := s.peerRekey
	s.peerRekey = nil
	if pending.inboundSPI != 0 {
		s.releaseChildSPI(pending.inboundSPI)
	}
	if pending.responderSPI != 0 {
		s.releaseIKESPI(pending.responderSPI)
	}
}

func (s *ikeSession) handleCreateChildSARequest(sa *ikeSA, message *ikeProtectedMessage) ([]payloadBody, error) {
	if sa != s.ike {
		return notificationPayloads(notificationTypeTemporaryFailure), nil
	}
	switch classifyCreateChildSARequest(message.payloads) {
	case createChildSARequestUnsupported:
		return notificationPayloads(notificationTypeNoAdditionalSAs), nil
	case createChildSARequestInvalid:
		return notificationPayloads(notificationTypeInvalidSyntax), nil
	}
	exchange, err := extractCreateChildSARekeyExchange(message.header, message.payloads)
	if err != nil {
		s.logger.DebugContext(s.ctx, "reject CREATE_CHILD_SA request: ", err)
		return notificationPayloads(notificationTypeInvalidSyntax), nil
	}
	if s.peerRekey != nil {
		return notificationPayloads(notificationTypeTemporaryFailure), nil
	}
	collision := s.rekeyCollision(exchange.kind)
	if s.operation != nil && s.operation.kind != localOperationDPD && collision == nil {
		return notificationPayloads(notificationTypeTemporaryFailure), nil
	}
	if exchange.kind == rekeyExchangeKindIKE {
		return s.handleIKERekeyRequest(sa, exchange, collision)
	}
	return s.handleChildRekeyRequest(sa, exchange, collision)
}

func (s *ikeSession) handleChildRekeyRequest(sa *ikeSA, exchange *createChildSARekeyExchange, collision *localOperation) ([]payloadBody, error) {
	child := s.child
	if binary.BigEndian.Uint32(exchange.rekeyNotification.spi) != child.esp.outboundSPI {
		return []payloadBody{&notifyPayload{
			protocolID:       protocolIDESP,
			notificationType: notificationTypeChildSANotFound,
			spi:              exchange.rekeyNotification.spi,
		}}, nil
	}
	inboundSPI := s.allocateChildSPI()
	selection, err := selectChildRekeyProposal(exchange.securityAssociation.proposals, child.suite, child.diffieHellman, inboundSPI,
		exchange.keyExchange, s.postQuantum != PostQuantumKeyExchangeDisabled)
	if err != nil || selection.invalidKeyExchangeGroup == 0 && selection.peerInboundSPI == child.esp.outboundSPI {
		s.releaseChildSPI(inboundSPI)
		return notificationPayloads(notificationTypeNoProposalChosen), nil
	}
	if selection.invalidKeyExchangeGroup != 0 {
		s.releaseChildSPI(inboundSPI)
		return []payloadBody{buildInvalidKeyExchangeNotification(selection.invalidKeyExchangeGroup)}, nil
	}
	initiatorSelectors := &trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: child.peerSelectors}
	responderSelectors := &trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: child.localSelectors}
	err = validateTrafficSelectorSelection(exchange.initiatorSelectors, initiatorSelectors)
	if err == nil {
		err = validateTrafficSelectorSelection(exchange.responderSelectors, responderSelectors)
	}
	if err != nil {
		s.releaseChildSPI(inboundSPI)
		return notificationPayloads(notificationTypeTrafficSelectorsUnacceptable), nil
	}
	nonce := generateIKENonce()
	secrets, err := newRekeyExchangeSecrets(selection.diffieHellman, nonce)
	if err != nil {
		s.releaseChildSPI(inboundSPI)
		return notificationPayloads(notificationTypeTemporaryFailure), nil
	}
	var followup *followupKEResponder
	var link *notifyPayload
	if len(selection.additional) != 0 {
		followup, link = newFollowupKEResponder(selection.additional)
	}
	responsePayloads := buildRekeyResponsePayloads(selection.proposal, secrets, initiatorSelectors, responderSelectors, link)
	keySeed, err := secrets.complete(exchange.nonce, exchange.keyExchange, false)
	if err != nil {
		s.releaseChildSPI(inboundSPI)
		return notificationPayloads(notificationTypeNoProposalChosen), nil
	}
	if collision != nil {
		collision.peerLowestNonce = lowerRekeyNonce(exchange.nonce.nonce, nonce)
	}
	if followup != nil {
		s.peerRekey = &peerRekey{
			kind:           rekeyExchangeKindChild,
			owner:          sa,
			followup:       followup,
			keySeed:        keySeed,
			childSuite:     selection.suite,
			diffieHellman:  selection.diffieHellman,
			inboundSPI:     inboundSPI,
			peerInboundSPI: selection.peerInboundSPI,
			collision:      collision,
		}
		if collision != nil {
			collision.peerPending = s.peerRekey
		}
		return responsePayloads, nil
	}
	newChild, err := s.newChildSA(sa.keys, selection.suite, selection.diffieHellman, keySeed.material(), false, inboundSPI, selection.peerInboundSPI, child.localSelectors, child.peerSelectors)
	if err != nil {
		return nil, err
	}
	if collision != nil {
		collision.peerChild = newChild
		newChild.retireAt = time.Now().Add(childSARekeyFallback)
		s.retiredChildren = append(s.retiredChildren, newChild)
		s.publish()
	} else {
		s.pendingChild = newChild
	}
	return responsePayloads, nil
}

func (s *ikeSession) handleIKERekeyRequest(sa *ikeSA, exchange *createChildSARekeyExchange, collision *localOperation) ([]payloadBody, error) {
	selection, err := selectIKERekeyProposal(exchange.securityAssociation.proposals, sa.keys.suite, exchange.keyExchange, s.postQuantum)
	if err != nil || selection.invalidKeyExchangeGroup == 0 && selection.peerInitiatorSPI == sa.initiatorSPI {
		return notificationPayloads(notificationTypeNoProposalChosen), nil
	}
	if selection.invalidKeyExchangeGroup != 0 {
		return []payloadBody{buildInvalidKeyExchangeNotification(selection.invalidKeyExchangeGroup)}, nil
	}
	responderSPI := s.allocateIKESPI()
	selection.proposal.spi = binary.BigEndian.AppendUint64(nil, responderSPI)
	nonce := generateIKENonce()
	secrets, err := newRekeyExchangeSecrets(selection.suite.diffieHellman, nonce)
	if err != nil {
		s.releaseIKESPI(responderSPI)
		return notificationPayloads(notificationTypeTemporaryFailure), nil
	}
	var followup *followupKEResponder
	var link *notifyPayload
	if len(selection.additional) != 0 {
		followup, link = newFollowupKEResponder(selection.additional)
	}
	responsePayloads := buildRekeyResponsePayloads(selection.proposal, secrets, nil, nil, link)
	keySeed, err := secrets.complete(exchange.nonce, exchange.keyExchange, false)
	if err != nil {
		s.releaseIKESPI(responderSPI)
		return notificationPayloads(notificationTypeNoProposalChosen), nil
	}
	if collision != nil {
		collision.peerLowestNonce = lowerRekeyNonce(exchange.nonce.nonce, nonce)
	}
	if followup != nil {
		s.peerRekey = &peerRekey{
			kind:         rekeyExchangeKindIKE,
			owner:        sa,
			followup:     followup,
			keySeed:      keySeed,
			ikeSuite:     selection.suite,
			initiatorSPI: selection.peerInitiatorSPI,
			responderSPI: responderSPI,
			collision:    collision,
		}
		if collision != nil {
			collision.peerPending = s.peerRekey
		}
		return responsePayloads, nil
	}
	newSA, err := newRekeyedIKESA(sa, selection.suite, keySeed, selection.peerInitiatorSPI, responderSPI, false)
	if err != nil {
		return nil, err
	}
	if collision != nil {
		collision.peerIKE = newSA
		newSA.retireAt = time.Now().Add(ikeSARekeyFallback)
		s.retiredIKE = append(s.retiredIKE, newSA)
	} else {
		s.pendingIKE = newSA
	}
	return responsePayloads, nil
}

func (s *ikeSession) handleFollowupRequest(sa *ikeSA, message *ikeProtectedMessage) ([]payloadBody, error) {
	pending := s.peerRekey
	if pending == nil || pending.owner != sa || !pending.followup.matches(findNotification(message.payloads, notificationTypeAdditionalKeyExchange), time.Now()) {
		return notificationPayloads(notificationTypeStateNotFound), nil
	}
	responsePayloads, completed, err := pending.followup.handleRequest(message.payloads)
	if err != nil {
		s.logger.DebugContext(s.ctx, "reject IKE_FOLLOWUP_KE request: ", err)
		s.releasePeerRekey()
		return notificationPayloads(notificationTypeInvalidSyntax), nil
	}
	if !completed {
		return responsePayloads, nil
	}
	pending.keySeed.additionalSecrets = pending.followup.sharedSecrets
	s.peerRekey = nil
	collision := pending.collision
	collisionActive := collision != nil && s.operation == collision && collision.stage == localOperationRequest
	if collisionActive {
		collision.peerPending = nil
	}
	if pending.kind == rekeyExchangeKindIKE {
		var newSA *ikeSA
		newSA, err = newRekeyedIKESA(sa, pending.ikeSuite, pending.keySeed, pending.initiatorSPI, pending.responderSPI, false)
		if err != nil {
			return nil, err
		}
		if collisionActive {
			collision.peerIKE = newSA
			newSA.retireAt = time.Now().Add(ikeSARekeyFallback)
			s.retiredIKE = append(s.retiredIKE, newSA)
		} else {
			s.pendingIKE = newSA
		}
		return responsePayloads, nil
	}
	newChild, err := s.newChildSA(sa.keys, pending.childSuite, pending.diffieHellman, pending.keySeed.material(), false,
		pending.inboundSPI, pending.peerInboundSPI, s.child.localSelectors, s.child.peerSelectors)
	if err != nil {
		return nil, err
	}
	if collisionActive {
		collision.peerChild = newChild
		newChild.retireAt = time.Now().Add(childSARekeyFallback)
		s.retiredChildren = append(s.retiredChildren, newChild)
		s.publish()
	} else {
		s.pendingChild = newChild
	}
	return responsePayloads, nil
}
