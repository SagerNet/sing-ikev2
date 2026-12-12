package ikev2

import (
	"crypto/hmac"
	"crypto/x509"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const initiatorInitRetryLimit = 5

func authenticationFailure(cause error) error {
	if E.IsMulti(cause, ErrClientAuthenticationFailed) {
		return cause
	}
	return E.Cause1(ErrClientAuthenticationFailed, cause)
}

func peerNotificationError(notification notificationType) error {
	switch notification {
	case notificationTypeAuthenticationFailed:
		return ErrClientAuthenticationFailed
	case notificationTypeNoProposalChosen:
		return E.New("peer notification NO_PROPOSAL_CHOSEN")
	case notificationTypeTrafficSelectorsUnacceptable:
		return E.New("peer notification TS_UNACCEPTABLE")
	case notificationTypeFailedCPRequired:
		return E.New("peer notification FAILED_CP_REQUIRED")
	case notificationTypeInvalidSyntax:
		return E.New("peer notification INVALID_SYNTAX")
	case notificationTypeUnsupportedCriticalPayload:
		return E.New("peer notification UNSUPPORTED_CRITICAL_PAYLOAD")
	case notificationTypeInternalAddressFailure:
		return E.New("peer notification INTERNAL_ADDRESS_FAILURE")
	case notificationTypeTemporaryFailure:
		return E.New("peer notification TEMPORARY_FAILURE")
	case notificationTypeNoAdditionalSAs:
		return E.New("peer notification NO_ADDITIONAL_SAS")
	default:
		return E.New("peer notification ", uint16(notification))
	}
}

type initiatorHandshakeState uint8

const (
	initiatorStateInit initiatorHandshakeState = iota
	initiatorStateIntermediate
	initiatorStateAuthentication
	initiatorStateEAP
	initiatorStateEAPAuthentication
	initiatorStateEstablished
)

type initiatorHandshakeOptions struct {
	profile              *initiatorProfile
	path                 ikePath
	retransmissionDelays []time.Duration
	floatPath            func(path ikePath) (ikePath, error)
}

type initiatorHandshake struct {
	profile              *initiatorProfile
	retransmissionDelays []time.Duration
	floatPath            func(path ikePath) (ikePath, error)
	path                 ikePath
	state                initiatorHandshakeState
	initiatorSPI         uint64
	ikeOffer             []proposal
	keyExchange          *kemChain
	cookie               []byte
	initNATDetection     []payloadBody
	initRequest          []byte
	initRetransmission   ikeRetransmission
	initRetries          int
	channel              *ikeChannel
	transcript           ikeHandshake
	localBehindNAT       bool
	childSPI             uint32
	childOffer           []proposal
	initiatorSelectors   *trafficSelectorPayload
	responderSelectors   *trafficSelectorPayload
	eap                  *eapClient
	responderIdentity    *identificationPayload
	mobike               bool
	additionalAddresses  []netip.Addr
	seed                 *establishedSeed
}

func startInitiatorHandshake(options initiatorHandshakeOptions, now time.Time) (*initiatorHandshake, error) {
	h := &initiatorHandshake{
		profile:              options.profile,
		retransmissionDelays: options.retransmissionDelays,
		floatPath:            options.floatPath,
		path:                 options.path,
		initiatorSPI:         generateIKESPI(),
		ikeOffer:             options.profile.policy.ikeOffer(0),
	}
	h.transcript.initiatorNonce = generateIKENonce()
	var err error
	h.keyExchange, err = newKEMChainInitiator(offeredKeyExchange(h.ikeOffer, transformIDKeyExchangeNone), false)
	if err != nil {
		return nil, err
	}
	h.sendInit(now)
	return h, nil
}

func (h *initiatorHandshake) close() {
	if h.eap != nil {
		closeEAPMethod(h.eap.method)
		h.eap = nil
	}
}

func (h *initiatorHandshake) retransmitDeadline() time.Time {
	if h.state == initiatorStateInit {
		return h.initRetransmission.deadline
	}
	deadline, _ := h.channel.retransmitDeadline()
	return deadline
}

func (h *initiatorHandshake) retransmit(now time.Time) error {
	if h.state != initiatorStateInit {
		return h.channel.retransmit(now)
	}
	due, err := h.initRetransmission.advance(now)
	if err != nil {
		return err
	}
	if due && h.path.traits().datagram {
		h.writeInit()
	}
	return nil
}

func (h *initiatorHandshake) receive(packet []byte, path ikePath, now time.Time) (bool, error) {
	header, err := parseIKEHeader(packet)
	if err != nil {
		return false, nil
	}
	if h.state == initiatorStateInit {
		return h.receiveInit(packet, header, path, now)
	}
	inbound := h.channel.receive(packet, header, path, now)
	if inbound.kind != ikeChannelInboundResponse {
		if inbound.err != nil {
			h.profile.logger.DebugContext(h.profile.ctx, "discard IKE handshake packet: ", inbound.err)
		}
		return false, nil
	}
	switch h.state {
	case initiatorStateIntermediate:
		return false, h.receiveIntermediate(inbound, now)
	case initiatorStateAuthentication:
		return h.receiveAuthentication(inbound.message.payloads, now)
	case initiatorStateEAP:
		return h.receiveEAP(inbound.message.payloads, now)
	default:
		return h.receiveEAPAuthentication(inbound.message.payloads)
	}
}

func (h *initiatorHandshake) sendInit(now time.Time) {
	var payloads []payloadBody
	if h.cookie != nil {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeCookie, data: h.cookie})
	}
	payloads = append(payloads,
		&securityAssociationPayload{proposals: h.ikeOffer},
		h.keyExchange.keyExchangePayload(),
		&noncePayload{nonce: h.transcript.initiatorNonce},
	)
	if h.initNATDetection == nil {
		h.initNATDetection = buildPathNATDetectionPayloads(h.initiatorSPI, 0, h.path)
	}
	payloads = append(payloads, h.initNATDetection...)
	payloads = append(payloads, &notifyPayload{notificationType: notificationTypeIKEv2FragmentationSupported})
	if h.profile.method != initiatorAuthenticationPresharedKey {
		payloads = append(payloads, buildSignatureHashAlgorithmsNotification())
	}
	if h.profile.policy.offersAdditionalKeyExchange() {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeIntermediateExchangeSupported})
	}
	request := &ikeMessage{
		header: ikeHeader{
			initiatorSPI: h.initiatorSPI,
			exchangeType: exchangeTypeIKESAInit,
			flags:        ikeFlagInitiator,
		},
		payloads: payloads,
	}
	h.initRequest = request.marshalBinary()
	h.initRetransmission = newIKERetransmission(h.retransmissionDelays, now)
	h.writeInit()
}

func (h *initiatorHandshake) writeInit() {
	err := h.path.writeIKE([][]byte{h.initRequest})
	if err != nil {
		h.profile.logger.DebugContext(h.profile.ctx, "write IKE_SA_INIT: ", err)
	}
}

func (h *initiatorHandshake) receiveInit(packet []byte, header ikeHeader, path ikePath, now time.Time) (bool, error) {
	if header.exchangeType != exchangeTypeIKESAInit || header.flags&ikeFlagResponse == 0 || header.initiatorSPI != h.initiatorSPI {
		return false, nil
	}
	message, err := parseIKEMessage(packet)
	if err != nil {
		h.profile.logger.DebugContext(h.profile.ctx, "discard invalid IKE_SA_INIT response: ", err)
		return false, nil
	}
	response, err := extractInitPayloads(message.payloads)
	if err != nil {
		return false, E.Cause(err, "parse IKE_SA_INIT response")
	}
	if response.cookie != nil || response.invalidKeyExchange != nil {
		return false, h.retryInit(response, now)
	}
	if response.errorNotification != nil {
		return false, peerNotificationError(response.errorNotification.notificationType)
	}
	if response.securityAssociation == nil || response.keyExchange == nil || response.nonce == nil {
		return false, E.New("IKE_SA_INIT response is missing SA, KE, or nonce")
	}
	if header.responderSPI == 0 {
		return false, E.New("IKE_SA_INIT response has a zero responder SPI")
	}
	selection, err := verifyIKEProposalSelection(h.ikeOffer, response.securityAssociation.proposals)
	if err != nil {
		return false, E.Cause(err, "verify IKE proposal selection")
	}
	if selection.suite.keyExchanges.hasAdditional() && !response.intermediateSupported {
		return false, E.New("peer selected an additional key exchange without INTERMEDIATE_EXCHANGE_SUPPORTED")
	}
	err = h.keyExchange.acceptPrimary(selection.suite.keyExchanges, response.keyExchange, nil)
	if err != nil {
		return false, E.Cause(err, "complete IKE_SA_INIT key exchange")
	}
	traits := path.traits()
	natSupported, localBehindNAT, _ := detectNAT(header.initiatorSPI, header.responderSPI, message.payloads, traits.local, traits.peer)
	if traits.datagram && !natSupported {
		return false, E.New("peer does not support NAT traversal, which is required for UDP encapsulation")
	}
	h.localBehindNAT = localBehindNAT
	h.transcript.initRequest = h.initRequest
	h.transcript.initResponse = message.raw
	h.transcript.responderNonce = response.nonce.nonce
	h.transcript.peerSignatureHashes = response.signatureHashes
	h.transcript.peerSignatureHashNotification = response.signatureHashNotification
	keys := deriveIKEKeyMaterial(selection.suite, h.transcript.initiatorNonce, h.transcript.responderNonce, h.keyExchange.primarySecret(), header.initiatorSPI, header.responderSPI)
	if traits.datagram && !traits.encapsulated {
		floated, err := h.floatPath(h.path)
		if err != nil {
			return false, E.Cause(err, "float to UDP encapsulation")
		}
		h.path = floated
	}
	h.channel, err = newIKEChannel(ikeChannelOptions{
		initiatorSPI:         header.initiatorSPI,
		responderSPI:         header.responderSPI,
		originalInitiator:    true,
		keys:                 keys,
		fragmentation:        response.fragmentationSupported,
		path:                 h.path,
		retransmissionDelays: h.retransmissionDelays,
		nextLocalMessageID:   1,
		onWriteError:         h.logWriteError,
	})
	if err != nil {
		return false, err
	}
	return false, h.continueKeyExchange(now)
}

func (h *initiatorHandshake) retryInit(response initPayloads, now time.Time) error {
	if response.cookie != nil && response.invalidKeyExchange != nil {
		return E.New("IKE_SA_INIT response combines COOKIE and INVALID_KE_PAYLOAD")
	}
	h.initRetries++
	if h.initRetries > initiatorInitRetryLimit {
		return E.New("IKE_SA_INIT retry limit exceeded")
	}
	if response.cookie != nil {
		h.cookie = response.cookie.data
	} else {
		group := transformID(binary.BigEndian.Uint16(response.invalidKeyExchange.data))
		if !offersKeyExchange(h.ikeOffer, group) {
			return E.New("peer requested key exchange method ", uint16(group), " which was not offered")
		}
		var err error
		h.keyExchange, err = newKEMChainInitiator(group, false)
		if err != nil {
			return err
		}
	}
	h.sendInit(now)
	return nil
}

func (h *initiatorHandshake) logWriteError(err error) {
	h.profile.logger.DebugContext(h.profile.ctx, "write IKE handshake message: ", err)
}

func (h *initiatorHandshake) continueKeyExchange(now time.Time) error {
	if !h.keyExchange.done() {
		payloads, err := h.keyExchange.requestPayloads()
		if err != nil {
			return err
		}
		_, err = h.channel.sendRequest(exchangeTypeIKEIntermediate, payloads, now)
		if err != nil {
			return err
		}
		h.state = initiatorStateIntermediate
		return nil
	}
	h.keyExchange = nil
	h.transcript.intermediateOctets = h.transcript.intermediate.signedOctetsSuffix(h.channel.nextLocalMessageID)
	return h.sendAuthentication(now)
}

func (h *initiatorHandshake) receiveIntermediate(inbound ikeChannelInbound, now time.Time) error {
	notification := errorNotification(inbound.message.payloads)
	if notification != nil {
		return peerNotificationError(notification.notificationType)
	}
	sharedSecret, err := h.keyExchange.acceptResponse(inbound.message.payloads)
	if err != nil {
		return E.Cause(err, "complete IKE_INTERMEDIATE key exchange")
	}
	keys := h.channel.keys
	h.transcript.intermediate.accumulate(keys, inbound.request, inbound.message)
	err = h.channel.updateKeys(deriveIntermediateIKEKeyMaterial(keys, sharedSecret, h.transcript.initiatorNonce, h.transcript.responderNonce, h.channel.initiatorSPI, h.channel.responderSPI))
	if err != nil {
		return err
	}
	return h.continueKeyExchange(now)
}

func (h *initiatorHandshake) sendAuthentication(now time.Time) error {
	profile := h.profile
	keys := h.channel.keys
	h.childSPI = generateChildSPI()
	h.childOffer = profile.policy.initialESPOffer(h.childSPI)
	h.initiatorSelectors = &trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: wildcardTrafficSelectors()}
	h.responderSelectors = &trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: wildcardTrafficSelectors()}
	signedOctets := h.transcript.signedOctets(keys, true, profile.localIdentity.marshalPayloadBody())
	payloads := []payloadBody{profile.localIdentity}
	switch profile.method {
	case initiatorAuthenticationPresharedKey:
		if profile.remoteIdentity != nil {
			payloads = append(payloads, profile.remoteIdentity)
		}
		payloads = append(payloads, &authenticationPayload{
			method:             authenticationMethodSharedKey,
			authenticationData: computePSKAuthentication(keys.suite.pseudorandom, profile.presharedKey, signedOctets),
		})
	case initiatorAuthenticationCertificate:
		authentication, err := signCertificateAuthentication(profile.certificate, signedOctets, h.transcript.peerSignatureHashes, h.transcript.peerSignatureHashNotification, rsaSignaturePaddingPKCS1)
		if err != nil {
			return authenticationFailure(err)
		}
		payloads = append(payloads, buildCertificatePayloads(profile.certificate)...)
		payloads = append(payloads, buildCertificateRequestPayload(profile.serverTrust))
		if profile.remoteIdentity != nil {
			payloads = append(payloads, profile.remoteIdentity)
		}
		payloads = append(payloads, authentication)
	case initiatorAuthenticationEAP:
		payloads = append(payloads, buildCertificateRequestPayload(profile.serverTrust))
		if profile.remoteIdentity != nil {
			payloads = append(payloads, profile.remoteIdentity)
		}
		h.eap = profile.newEAPClient()
	}
	payloads = append(payloads,
		&notifyPayload{notificationType: notificationTypeInitialContact},
		&notifyPayload{notificationType: notificationTypeMOBIKESupported},
		buildConfigurationRequest(),
		&securityAssociationPayload{proposals: h.childOffer},
		h.initiatorSelectors,
		h.responderSelectors,
	)
	_, err := h.channel.sendRequest(exchangeTypeIKEAuth, payloads, now)
	if err != nil {
		return err
	}
	h.state = initiatorStateAuthentication
	return nil
}

func (h *initiatorHandshake) extractAuthentication(payloads []payloadBody) (authPayloads, error) {
	response, err := extractAuthPayloads(payloads)
	if err != nil {
		return response, E.Cause(err, "parse IKE_AUTH response")
	}
	if response.mobikeSupported {
		h.mobike = true
	}
	if response.additionalAddressesListed {
		h.additionalAddresses = response.additionalAddresses
	}
	if response.errorNotification != nil {
		err = peerNotificationError(response.errorNotification.notificationType)
		if response.authentication != nil {
			h.abandon()
		}
		return response, err
	}
	return response, nil
}

func (h *initiatorHandshake) abandon() {
	err := h.channel.sendFinalRequest(exchangeTypeInformational, []payloadBody{&deletePayload{protocolID: protocolIDIKE}})
	if err != nil {
		h.logWriteError(err)
	}
}

func (h *initiatorHandshake) reportAuthenticationFailure() {
	err := h.channel.sendFinalRequest(exchangeTypeInformational, []payloadBody{&notifyPayload{notificationType: notificationTypeAuthenticationFailed}})
	if err != nil {
		h.logWriteError(err)
	}
}

func (h *initiatorHandshake) receiveAuthentication(payloads []payloadBody, now time.Time) (bool, error) {
	response, err := h.extractAuthentication(payloads)
	if err != nil {
		return false, err
	}
	switch h.profile.method {
	case initiatorAuthenticationPresharedKey:
		err = h.verifyResponderSharedKey(response, response.responderIdentity, h.profile.presharedKey)
		if err != nil {
			h.reportAuthenticationFailure()
			return false, err
		}
		h.responderIdentity = response.responderIdentity
		return h.completeChild(response)
	case initiatorAuthenticationCertificate:
		if response.extensibleAuthentication != nil {
			return false, authenticationFailure(E.New("certificate IKE_AUTH response contains EAP"))
		}
		err = h.verifyResponderCertificate(response)
		if err != nil {
			h.reportAuthenticationFailure()
			return false, err
		}
		h.responderIdentity = response.responderIdentity
		return h.completeChild(response)
	default:
		err = h.verifyResponderCertificate(response)
		if err != nil {
			return false, err
		}
		h.responderIdentity = response.responderIdentity
		return false, h.continueEAP(response, now)
	}
}

func (h *initiatorHandshake) receiveEAP(payloads []payloadBody, now time.Time) (bool, error) {
	response, err := h.extractAuthentication(payloads)
	if err != nil {
		return false, err
	}
	return false, h.continueEAP(response, now)
}

func (h *initiatorHandshake) continueEAP(response authPayloads, now time.Time) error {
	if response.extensibleAuthentication == nil {
		return authenticationFailure(E.New("IKE_AUTH response is missing EAP"))
	}
	reply, complete, err := h.eap.process(response.extensibleAuthentication.packet)
	if err != nil {
		return authenticationFailure(err)
	}
	if !complete {
		_, err = h.channel.sendRequest(exchangeTypeIKEAuth, []payloadBody{&extensibleAuthenticationPayload{packet: reply}}, now)
		if err != nil {
			return err
		}
		h.state = initiatorStateEAP
		return nil
	}
	keys := h.channel.keys
	masterSessionKey := h.eap.method.masterSessionKey()
	_, err = h.channel.sendRequest(exchangeTypeIKEAuth, []payloadBody{&authenticationPayload{
		method:             authenticationMethodSharedKey,
		authenticationData: computePSKAuthentication(keys.suite.pseudorandom, masterSessionKey, h.transcript.signedOctets(keys, true, h.profile.localIdentity.marshalPayloadBody())),
	}}, now)
	if err != nil {
		return err
	}
	h.state = initiatorStateEAPAuthentication
	return nil
}

func (h *initiatorHandshake) receiveEAPAuthentication(payloads []payloadBody) (bool, error) {
	response, err := h.extractAuthentication(payloads)
	if err != nil {
		return false, err
	}
	err = h.verifyResponderSharedKey(response, h.responderIdentity, h.eap.method.masterSessionKey())
	if err != nil {
		h.reportAuthenticationFailure()
		return false, err
	}
	closeEAPMethod(h.eap.method)
	h.eap = nil
	return h.completeChild(response)
}

func (h *initiatorHandshake) verifyResponderIdentity(received *identificationPayload) error {
	if received == nil {
		return E.New("IKE_AUTH response is missing the responder identity")
	}
	if h.profile.remoteIdentity != nil && !equalIdentifications(h.profile.remoteIdentity, received) {
		return E.New("unexpected responder identity ", identificationText(received))
	}
	return nil
}

func (h *initiatorHandshake) verifyResponderSharedKey(response authPayloads, responderIdentity *identificationPayload, key []byte) error {
	if response.authentication == nil {
		return authenticationFailure(E.New("IKE_AUTH response is missing responder authentication"))
	}
	if response.authentication.method != authenticationMethodSharedKey {
		return authenticationFailure(E.New("peer used authentication method ", uint8(response.authentication.method)))
	}
	err := h.verifyResponderIdentity(responderIdentity)
	if err != nil {
		return authenticationFailure(err)
	}
	keys := h.channel.keys
	expected := computePSKAuthentication(keys.suite.pseudorandom, key, h.transcript.signedOctets(keys, false, responderIdentity.marshalPayloadBody()))
	if !hmac.Equal(expected, response.authentication.authenticationData) {
		return authenticationFailure(E.New("invalid responder shared key authentication"))
	}
	return nil
}

func (h *initiatorHandshake) verifyResponderCertificate(response authPayloads) error {
	if response.authentication == nil || len(response.certificates) == 0 {
		return authenticationFailure(E.New("IKE_AUTH response is missing responder certificate authentication"))
	}
	err := h.verifyResponderIdentity(response.responderIdentity)
	if err != nil {
		return authenticationFailure(err)
	}
	serverCertificate, err := verifyPeerCertificate(response.certificates, h.profile.serverTrust, response.responderIdentity, h.profile.serverName, x509.ExtKeyUsageServerAuth, h.profile.timeFunc)
	if err != nil {
		return authenticationFailure(err)
	}
	keys := h.channel.keys
	_, err = verifyCertificateAuthentication(serverCertificate, h.transcript.signedOctets(keys, false, response.responderIdentity.marshalPayloadBody()), response.authentication, h.transcript.peerSignatureHashNotification)
	if err != nil {
		return authenticationFailure(err)
	}
	return nil
}

func (h *initiatorHandshake) completeChild(response authPayloads) (bool, error) {
	err := h.negotiateChild(response)
	if err != nil {
		h.abandon()
		return false, err
	}
	h.state = initiatorStateEstablished
	return true, nil
}

func (h *initiatorHandshake) negotiateChild(response authPayloads) error {
	if response.securityAssociation == nil || response.initiatorSelectors == nil || response.responderSelectors == nil || response.configuration == nil {
		return E.New("IKE_AUTH response is missing SA, TSi, TSr, or CP")
	}
	if response.transportMode {
		return E.New("peer selected transport mode")
	}
	selection, err := verifyESPProposalSelection(h.childOffer, response.securityAssociation.proposals)
	if err != nil {
		return E.Cause(err, "verify initial Child SA proposal selection")
	}
	err = validateTrafficSelectorSelection(h.initiatorSelectors, response.initiatorSelectors)
	if err != nil {
		return E.Cause(err, "verify selected initiator traffic selectors")
	}
	err = validateTrafficSelectorSelection(h.responderSelectors, response.responderSelectors)
	if err != nil {
		return E.Cause(err, "verify selected responder traffic selectors")
	}
	configuration, err := parseConfigurationReply(response.configuration, response.responderSelectors.selectors)
	if err != nil {
		return E.Cause(err, "parse IKE configuration reply")
	}
	localSelectors, err := narrowTrafficSelectors(response.initiatorSelectors, hostTrafficSelectors(configuration.Addresses), payloadTypeTrafficSelectorInitiator)
	if err != nil {
		return E.Cause(err, "bind initiator traffic selectors to assigned addresses")
	}
	if len(compileTrafficSelectors(localSelectors.selectors)) == 0 || len(compileTrafficSelectors(response.responderSelectors.selectors)) == 0 {
		return E.New("negotiated traffic selectors restrict protocols or ports")
	}
	configuration.RemoteAddress = h.path.traits().peer.Addr()
	h.seed = &establishedSeed{
		channel:                 h.channel,
		mobike:                  h.mobike,
		peerAdditionalAddresses: h.additionalAddresses,
		localBehindNAT:          h.localBehindNAT,
		child: establishedChild{
			keys:           deriveChildKeyMaterial(h.channel.keys, selection.suite, slices.Concat(h.transcript.initiatorNonce, h.transcript.responderNonce)),
			inboundSPI:     h.childSPI,
			outboundSPI:    selection.peerSPI,
			localSelectors: localSelectors.selectors,
			peerSelectors:  response.responderSelectors.selectors,
		},
		configuration: configuration,
	}
	return nil
}
