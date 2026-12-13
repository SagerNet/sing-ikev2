package ikev2

import (
	"bytes"
	"crypto/hmac"
	"crypto/x509"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type responderInitRequest struct {
	message  *ikeMessage
	payloads initPayloads
}

func parseResponderInitRequest(packet []byte) (*responderInitRequest, error) {
	message, err := parseIKEMessage(packet)
	if err != nil {
		return nil, err
	}
	if message.header.exchangeType != exchangeTypeIKESAInit || message.header.flags&ikeFlagResponse != 0 {
		return nil, E.New("not an IKE_SA_INIT request")
	}
	payloads, err := extractInitPayloads(message.payloads)
	if err != nil {
		return nil, err
	}
	if payloads.securityAssociation == nil || payloads.keyExchange == nil || payloads.nonce == nil {
		return nil, E.New("IKE_SA_INIT request is missing SA, KE, or nonce")
	}
	return &responderInitRequest{message: message, payloads: payloads}, nil
}

func respondInitNotification(request *responderInitRequest, notification *notifyPayload, path ikePath) error {
	response := (&ikeMessage{
		header: ikeHeader{
			initiatorSPI: request.message.header.initiatorSPI,
			exchangeType: exchangeTypeIKESAInit,
			flags:        ikeFlagResponse,
		},
		payloads: []payloadBody{notification},
	}).marshalBinary()
	if len(response) > len(request.message.raw) {
		return nil
	}
	return path.writeIKE([][]byte{response})
}

type responderHandshakeOptions struct {
	profile              *responderProfile
	request              *responderInitRequest
	path                 ikePath
	responderSPI         uint64
	inboundChildSPI      uint32
	retransmissionDelays []time.Duration
}

type responderHandshakeState uint8

const (
	responderStateKeyExchange responderHandshakeState = iota
	responderStateEAP
	responderStateEAPAuthentication
	responderStateAuthorized
)

type responderProgress uint8

const (
	responderInProgress responderProgress = iota
	responderAuthorized
)

type responderAuthorization struct {
	identity       string
	username       string
	initialContact bool
	requested      requestedConfiguration
}

type responderHandshake struct {
	profile                *responderProfile
	path                   ikePath
	state                  responderHandshakeState
	keyExchange            *kemChain
	channel                *ikeChannel
	transcript             ikeHandshake
	localBehindNAT         bool
	inboundChildSPI        uint32
	request                authPayloads
	requested              requestedConfiguration
	childSelection         childProposalSelection
	responderIdentity      *identificationPayload
	authenticationPayloads []payloadBody
	eap                    *eapServer
	masterSessionKey       []byte
	identity               string
	username               string
	pendingHeader          ikeHeader
}

func startResponderHandshake(options responderHandshakeOptions) (*responderHandshake, error) {
	profile := options.profile
	request := options.request
	path := options.path
	traits := path.traits()
	if traits.datagram && !traits.encapsulated && !request.payloads.natDetection {
		err := respondInitNotification(request, &notifyPayload{notificationType: notificationTypeNoProposalChosen}, path)
		return nil, E.Errors(E.New("initiator does not support NAT traversal, which is required for UDP encapsulation"), err)
	}
	selection, err := profile.policy.selectIKE(request.payloads.securityAssociation.proposals, transformID(request.payloads.keyExchange.diffieHellmanGroup), request.payloads.intermediateSupported, 0)
	if err != nil {
		notification := &notifyPayload{notificationType: notificationTypeNoProposalChosen}
		if invalidKeyExchange, loaded := E.Cast[*invalidKeyExchangeError](err); loaded {
			notification = buildInvalidKeyExchangeNotification(invalidKeyExchange.group)
		}
		return nil, E.Errors(E.Cause(err, "select IKE proposal"), respondInitNotification(request, notification, path))
	}
	keyExchange, keyExchangePayload, err := newKEMChainResponder(selection.suite.keyExchanges, request.payloads.keyExchange, false)
	if err != nil {
		writeErr := respondInitNotification(request, &notifyPayload{notificationType: notificationTypeInvalidSyntax}, path)
		return nil, E.Errors(E.Cause(err, "complete IKE_SA_INIT key exchange"), writeErr)
	}
	initiatorSPI := request.message.header.initiatorSPI
	responderNonce := generateIKENonce()
	payloads := []payloadBody{
		&securityAssociationPayload{proposals: []proposal{selection.proposal}},
		keyExchangePayload,
		&noncePayload{nonce: responderNonce},
	}
	if profile.clientTrust != nil {
		payloads = append(payloads, buildCertificateRequestPayload(profile.clientTrust))
	}
	payloads = append(payloads, buildPathNATDetectionPayloads(initiatorSPI, options.responderSPI, path)...)
	if request.payloads.fragmentationSupported {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeIKEv2FragmentationSupported})
	}
	if profile.certificates != nil {
		payloads = append(payloads, buildSignatureHashAlgorithmsNotification())
	}
	if request.payloads.intermediateSupported {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeIntermediateExchangeSupported})
	}
	response := (&ikeMessage{
		header: ikeHeader{
			initiatorSPI: initiatorSPI,
			responderSPI: options.responderSPI,
			exchangeType: exchangeTypeIKESAInit,
			flags:        ikeFlagResponse,
		},
		payloads: payloads,
	}).marshalBinary()
	_, localBehindNAT, _ := detectNAT(initiatorSPI, 0, request.message.payloads, traits.local, traits.peer)
	if !traits.local.Addr().IsValid() || traits.local.Addr().IsUnspecified() {
		localBehindNAT = false
	}
	keys := deriveIKEKeyMaterial(selection.suite, request.payloads.nonce.nonce, responderNonce, keyExchange.primarySecret(), initiatorSPI, options.responderSPI)
	h := &responderHandshake{
		profile:         profile,
		path:            path,
		keyExchange:     keyExchange,
		localBehindNAT:  localBehindNAT,
		inboundChildSPI: options.inboundChildSPI,
		transcript: ikeHandshake{
			initRequest:                   request.message.raw,
			initResponse:                  response,
			initiatorNonce:                request.payloads.nonce.nonce,
			responderNonce:                responderNonce,
			peerSignatureHashes:           request.payloads.signatureHashes,
			peerSignatureHashNotification: request.payloads.signatureHashNotification,
		},
	}
	h.channel, err = newIKEChannel(ikeChannelOptions{
		initiatorSPI:         initiatorSPI,
		responderSPI:         options.responderSPI,
		keys:                 keys,
		fragmentation:        request.payloads.fragmentationSupported,
		path:                 path,
		retransmissionDelays: options.retransmissionDelays,
		nextRemoteMessageID:  1,
		onWriteError:         h.logWriteError,
	})
	if err != nil {
		return nil, err
	}
	retainPath(path)
	h.writeInitResponse(path)
	return h, nil
}

func (h *responderHandshake) logWriteError(err error) {
	h.profile.logger.DebugContext(h.profile.ctx, "write IKE handshake message: ", err)
}

func (h *responderHandshake) writeInitResponse(path ikePath) {
	err := path.writeIKE([][]byte{h.transcript.initResponse})
	if err != nil {
		h.logWriteError(err)
	}
}

func (h *responderHandshake) authorization() responderAuthorization {
	return responderAuthorization{
		identity:       h.identity,
		username:       h.username,
		initialContact: h.request.initialContact,
		requested:      h.requested,
	}
}

func (h *responderHandshake) close() {
	if h.eap != nil {
		closeEAPMethod(h.eap.method)
		h.eap = nil
	}
	releasePath(h.path)
}

func (h *responderHandshake) receiveInit(packet []byte, path ikePath) {
	if h.state == responderStateKeyExchange && bytes.Equal(packet, h.transcript.initRequest) {
		h.writeInitResponse(path)
	}
}

func (h *responderHandshake) receive(packet []byte, header ikeHeader, path ikePath, now time.Time) (responderProgress, error) {
	inbound := h.channel.receive(packet, header, path, now)
	switch inbound.kind {
	case ikeChannelInboundRequest:
	case ikeChannelInboundMalformedRequest:
		notification := &notifyPayload{notificationType: notificationTypeInvalidSyntax}
		if unsupported, loaded := E.Cast[*unsupportedCriticalPayloadError](inbound.syntaxError); loaded {
			notification = &notifyPayload{notificationType: notificationTypeUnsupportedCriticalPayload, data: []byte{byte(unsupported.payloadType)}}
		}
		_, err := h.channel.respond(inbound.header, []payloadBody{notification}, inbound.path)
		return responderInProgress, E.Errors(inbound.syntaxError, err)
	default:
		if inbound.err != nil {
			h.profile.logger.DebugContext(h.profile.ctx, "discard IKE handshake packet: ", inbound.err)
		}
		return responderInProgress, nil
	}
	if h.state == responderStateAuthorized {
		return responderInProgress, nil
	}
	err := h.updatePath(inbound.path)
	if err != nil {
		return responderInProgress, err
	}
	if inbound.header.exchangeType == exchangeTypeIKEAuth && !h.path.traits().encapsulated {
		return responderInProgress, h.reject(inbound.header, notificationTypeNoProposalChosen, E.New("IKE_AUTH arrived on a path without UDP encapsulation"))
	}
	switch inbound.header.exchangeType {
	case exchangeTypeIKEIntermediate:
		return responderInProgress, h.receiveIntermediate(inbound)
	case exchangeTypeIKEAuth:
		switch h.state {
		case responderStateKeyExchange:
			return h.receiveAuthentication(inbound)
		case responderStateEAP:
			return responderInProgress, h.receiveEAP(inbound)
		default:
			return h.receiveEAPAuthentication(inbound)
		}
	case exchangeTypeInformational:
		_, err = h.channel.respond(inbound.header, nil, inbound.path)
		if slices.ContainsFunc(inbound.message.payloads, func(payload payloadBody) bool {
			_, isDelete := payload.(*deletePayload)
			return isDelete
		}) {
			return responderInProgress, E.Errors(E.New("initiator deleted the IKE SA during the handshake"), err)
		}
		return responderInProgress, err
	default:
		return responderInProgress, h.reject(inbound.header, notificationTypeInvalidSyntax, E.New("unexpected exchange type during the handshake: ", uint8(inbound.header.exchangeType)))
	}
}

func (h *responderHandshake) updatePath(path ikePath) error {
	if samePath(path, h.path) {
		return nil
	}
	retainPath(path)
	releasePath(h.path)
	h.path = path
	return h.channel.rebindPath(path)
}

func (h *responderHandshake) reject(header ikeHeader, notification notificationType, cause error) error {
	_, err := h.channel.respond(header, []payloadBody{&notifyPayload{notificationType: notification}}, h.path)
	return E.Errors(cause, err)
}

func (h *responderHandshake) receiveIntermediate(inbound ikeChannelInbound) error {
	if h.state != responderStateKeyExchange || h.keyExchange == nil || h.keyExchange.done() {
		return h.reject(inbound.header, notificationTypeInvalidSyntax, E.New("unexpected IKE_INTERMEDIATE request"))
	}
	payloads, sharedSecret, err := h.keyExchange.handleRequest(inbound.message.payloads)
	if err != nil {
		return h.reject(inbound.header, notificationTypeInvalidSyntax, E.Cause(err, "complete IKE_INTERMEDIATE key exchange"))
	}
	response, err := h.channel.respond(inbound.header, payloads, h.path)
	if err != nil {
		return err
	}
	keys := h.channel.keys
	h.transcript.intermediate.accumulate(keys, inbound.message, response)
	return h.channel.updateKeys(deriveIntermediateIKEKeyMaterial(keys, sharedSecret, h.transcript.initiatorNonce, h.transcript.responderNonce, h.channel.initiatorSPI, h.channel.responderSPI))
}

func (h *responderHandshake) receiveAuthentication(inbound ikeChannelInbound) (responderProgress, error) {
	header := inbound.header
	if !h.keyExchange.done() {
		return responderInProgress, h.reject(header, notificationTypeInvalidSyntax, E.New("IKE_AUTH request before the negotiated IKE_INTERMEDIATE exchanges"))
	}
	h.keyExchange = nil
	h.transcript.intermediateOctets = h.transcript.intermediate.signedOctetsSuffix(header.messageID)
	request, err := extractAuthPayloads(inbound.message.payloads)
	if err != nil {
		return responderInProgress, h.reject(header, notificationTypeInvalidSyntax, E.Cause(err, "parse IKE_AUTH request"))
	}
	if request.initiatorIdentity == nil || request.securityAssociation == nil || request.initiatorSelectors == nil || request.responderSelectors == nil {
		return responderInProgress, h.reject(header, notificationTypeInvalidSyntax, E.New("IKE_AUTH request is missing IDi, SA, TSi, or TSr"))
	}
	if request.configuration == nil {
		return responderInProgress, h.reject(header, notificationTypeFailedCPRequired, E.New("IKE_AUTH request is missing the configuration request"))
	}
	h.requested, err = inspectConfigurationRequest(request.configuration)
	if err != nil {
		return responderInProgress, h.reject(header, notificationTypeFailedCPRequired, err)
	}
	if request.transportMode {
		return responderInProgress, h.reject(header, notificationTypeNoProposalChosen, E.New("initiator requested transport mode"))
	}
	h.childSelection, err = h.profile.policy.selectInitialESP(request.securityAssociation.proposals, h.inboundChildSPI)
	if err != nil {
		return responderInProgress, h.reject(header, notificationTypeNoProposalChosen, E.Cause(err, "select initial Child SA proposal"))
	}
	h.request = request
	switch {
	case request.authentication != nil && request.extensibleAuthentication == nil:
		if request.authentication.method == authenticationMethodSharedKey {
			err = h.authenticateSharedKey()
		} else {
			err = h.authenticateCertificate()
		}
		if err != nil {
			return responderInProgress, h.rejectAuthentication(header, err)
		}
		h.authorize(header)
		return responderAuthorized, nil
	case request.authentication == nil && request.extensibleAuthentication == nil:
		err = h.startEAP(header)
		if err != nil {
			return responderInProgress, h.rejectAuthentication(header, err)
		}
		return responderInProgress, nil
	default:
		return responderInProgress, h.rejectAuthentication(header, E.New("invalid IKE_AUTH authentication payload combination"))
	}
}

func (h *responderHandshake) rejectAuthentication(header ikeHeader, cause error) error {
	h.profile.logger.WarnContext(h.profile.ctx, "authentication rejected", describePeer(" for peer ", h.path.traits().peer), ": ", cause)
	return h.reject(header, notificationTypeAuthenticationFailed, cause)
}

func (h *responderHandshake) authorize(header ikeHeader) {
	h.pendingHeader = header
	h.state = responderStateAuthorized
}

func (h *responderHandshake) initiatorSignedOctets() []byte {
	return h.transcript.signedOctets(h.channel.keys, true, h.request.initiatorIdentity.marshalPayloadBody())
}

func (h *responderHandshake) responderSignedOctets(identity *identificationPayload) []byte {
	return h.transcript.signedOctets(h.channel.keys, false, identity.marshalPayloadBody())
}

func (h *responderHandshake) authenticateSharedKey() error {
	profile := h.profile
	if len(profile.presharedKey) == 0 {
		return E.New("pre-shared key authentication is not enabled")
	}
	pseudorandom := h.channel.keys.suite.pseudorandom
	if !hmac.Equal(computePSKAuthentication(pseudorandom, profile.presharedKey, h.initiatorSignedOctets()), h.request.authentication.authenticationData) {
		return E.New("invalid pre-shared key authentication")
	}
	identity, err := h.sharedKeyIdentity()
	if err != nil {
		return err
	}
	h.responderIdentity = identity
	h.authenticationPayloads = []payloadBody{identity, &authenticationPayload{
		method:             authenticationMethodSharedKey,
		authenticationData: computePSKAuthentication(pseudorandom, profile.presharedKey, h.responderSignedOctets(identity)),
	}}
	h.identity = "psk:" + identificationText(h.request.initiatorIdentity)
	return nil
}

func (h *responderHandshake) sharedKeyIdentity() (*identificationPayload, error) {
	profile := h.profile
	traits := h.path.traits()
	if profile.certificates != nil {
		_, identity, err := profile.certificates.resolve(h.request.responderIdentity, traits.local, traits.peer)
		return identity, err
	}
	if profile.localIdentity != nil {
		return profile.localIdentity, nil
	}
	local := traits.local.Addr()
	if local.IsValid() && !local.IsUnspecified() {
		return newAddressIdentification(payloadTypeIdentificationResponder, local), nil
	}
	if requested := h.request.responderIdentity; requested != nil {
		return &identificationPayload{kind: payloadTypeIdentificationResponder, identificationType: requested.identificationType, data: requested.data}, nil
	}
	return &identificationPayload{kind: payloadTypeIdentificationResponder, identificationType: identificationTypeNull}, nil
}

func (h *responderHandshake) authenticateCertificate() error {
	profile := h.profile
	if profile.clientTrust == nil {
		return E.New("certificate authentication is not enabled")
	}
	clientCertificate, err := verifyPeerCertificate(h.request.certificates, profile.clientTrust, h.request.initiatorIdentity, "", x509.ExtKeyUsageClientAuth, profile.timeFunc)
	if err != nil {
		return err
	}
	peerScheme, err := verifyCertificateAuthentication(clientCertificate, h.initiatorSignedOctets(), h.request.authentication, h.transcript.peerSignatureHashNotification)
	if err != nil {
		return err
	}
	traits := h.path.traits()
	certificate, identity, err := profile.certificates.resolve(h.request.responderIdentity, traits.local, traits.peer)
	if err != nil {
		return err
	}
	signatureHashes := h.transcript.peerSignatureHashes
	rsaPadding := rsaSignaturePaddingPKCS1
	if peerScheme != nil && peerScheme.publicKey == x509.RSA && certificate.Leaf.PublicKeyAlgorithm == x509.RSA {
		signatureHashes = []signatureHashAlgorithm{peerScheme.hashID}
		rsaPadding = peerScheme.rsaPadding
	}
	authentication, err := signCertificateAuthentication(certificate, h.responderSignedOctets(identity), signatureHashes, h.transcript.peerSignatureHashNotification, rsaPadding)
	if err != nil {
		return err
	}
	h.responderIdentity = identity
	h.authenticationPayloads = append(append([]payloadBody{identity}, buildCertificatePayloads(certificate)...), authentication)
	h.identity = "certificate:" + identificationText(h.request.initiatorIdentity)
	return nil
}

func (h *responderHandshake) startEAP(header ikeHeader) error {
	profile := h.profile
	if profile.eapUsers == nil && profile.eapTLSTrust == nil {
		return E.New("EAP authentication is not enabled")
	}
	traits := h.path.traits()
	certificate, identity, err := profile.certificates.resolve(h.request.responderIdentity, traits.local, traits.peer)
	if err != nil {
		return err
	}
	authentication, err := signCertificateAuthentication(certificate, h.responderSignedOctets(identity), h.transcript.peerSignatureHashes, h.transcript.peerSignatureHashNotification, rsaSignaturePaddingPKCS1)
	if err != nil {
		return err
	}
	h.eap = &eapServer{constructors: profile.eapMethods(certificate), identifier: randomNonzeroEAPIdentifier()}
	payloads := append(append([]payloadBody{identity}, buildCertificatePayloads(certificate)...), authentication, &extensibleAuthenticationPayload{
		packet: &eapPacket{code: eapCodeRequest, identifier: h.eap.identifier, packetType: eapTypeIdentity},
	})
	_, err = h.channel.respond(header, payloads, h.path)
	if err != nil {
		return err
	}
	h.responderIdentity = identity
	h.state = responderStateEAP
	return nil
}

func (h *responderHandshake) receiveEAP(inbound ikeChannelInbound) error {
	var (
		result   eapServerResult
		eapError error
	)
	eapPayload, _ := common.Find(inbound.message.payloads, func(payload payloadBody) bool {
		_, isEAP := payload.(*extensibleAuthenticationPayload)
		return isEAP
	}).(*extensibleAuthenticationPayload)
	if eapPayload != nil {
		result, eapError = h.eap.process(eapPayload.packet)
	} else {
		eapError = E.New("IKE_AUTH request is missing EAP")
	}
	if eapError != nil {
		h.profile.logger.WarnContext(h.profile.ctx, "authentication rejected", describePeer(" for peer ", h.path.traits().peer), ": ", eapError)
		result = h.eap.reject()
	}
	_, err := h.channel.respond(inbound.header, []payloadBody{&extensibleAuthenticationPayload{packet: result.packet}}, h.path)
	switch result.outcome {
	case eapServerOutcomeAuthenticated:
		h.masterSessionKey = bytes.Clone(h.eap.method.masterSessionKey())
		h.identity, h.username = h.eap.method.authenticatedIdentity()
		closeEAPMethod(h.eap.method)
		h.eap = nil
		h.state = responderStateEAPAuthentication
	case eapServerOutcomeRejected:
		if eapError == nil {
			eapError = E.New("EAP authentication rejected")
		}
		return E.Errors(eapError, err)
	}
	return err
}

func (h *responderHandshake) receiveEAPAuthentication(inbound ikeChannelInbound) (responderProgress, error) {
	authentication, _ := common.Find(inbound.message.payloads, func(payload payloadBody) bool {
		_, isAuthentication := payload.(*authenticationPayload)
		return isAuthentication
	}).(*authenticationPayload)
	if authentication == nil || authentication.method != authenticationMethodSharedKey {
		return responderInProgress, h.rejectAuthentication(inbound.header, E.New("invalid EAP final authentication payload"))
	}
	pseudorandom := h.channel.keys.suite.pseudorandom
	if !hmac.Equal(computePSKAuthentication(pseudorandom, h.masterSessionKey, h.initiatorSignedOctets()), authentication.authenticationData) {
		return responderInProgress, h.rejectAuthentication(inbound.header, E.New("invalid EAP final authentication"))
	}
	h.authenticationPayloads = []payloadBody{&authenticationPayload{
		method:             authenticationMethodSharedKey,
		authenticationData: computePSKAuthentication(pseudorandom, h.masterSessionKey, h.responderSignedOctets(h.responderIdentity)),
	}}
	h.authorize(inbound.header)
	return responderAuthorized, nil
}

func (h *responderHandshake) refuse(notification notificationType) {
	_, err := h.channel.respond(h.pendingHeader, []payloadBody{&notifyPayload{notificationType: notification}}, h.path)
	if err != nil {
		h.logWriteError(err)
	}
}

func (h *responderHandshake) prepareAcceptance(addresses []netip.Prefix, additionalAddresses []netip.Addr) (*establishedSeed, error) {
	initiatorSelectors, err := narrowTrafficSelectors(h.request.initiatorSelectors, hostTrafficSelectors(addresses), payloadTypeTrafficSelectorInitiator)
	if err == nil {
		initiatorRanges := compileTrafficSelectors(initiatorSelectors.selectors)
		if !common.All(addresses, func(address netip.Prefix) bool {
			return addressRangesContain(initiatorRanges, address.Addr())
		}) {
			err = E.New("assigned addresses are outside the initiator traffic selectors")
		}
	}
	if err != nil {
		h.refuse(notificationTypeTrafficSelectorsUnacceptable)
		return nil, E.Cause(err, "narrow initiator traffic selectors")
	}
	configuration := h.profile.configuration
	responderSelectors, err := narrowTrafficSelectors(h.request.responderSelectors, common.Map(configuration.routesFor(addresses), trafficSelectorForPrefix), payloadTypeTrafficSelectorResponder)
	if err == nil && len(compileTrafficSelectors(responderSelectors.selectors)) == 0 {
		err = E.New("responder traffic selectors restrict protocols or ports")
	}
	if err != nil {
		h.refuse(notificationTypeTrafficSelectorsUnacceptable)
		return nil, E.Cause(err, "narrow responder traffic selectors")
	}
	payloads := slices.Clone(h.authenticationPayloads)
	if h.request.mobikeSupported {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeMOBIKESupported})
		payloads = append(payloads, additionalAddressNotifications(additionalAddresses)...)
	}
	payloads = append(payloads,
		configuration.buildReply(h.requested, addresses),
		&securityAssociationPayload{proposals: []proposal{h.childSelection.proposal}},
		initiatorSelectors,
		responderSelectors,
	)
	err = h.channel.prepareResponse(h.pendingHeader, payloads, h.path)
	if err != nil {
		return nil, err
	}
	return &establishedSeed{
		channel:        h.channel,
		mobike:         h.request.mobikeSupported,
		localBehindNAT: h.localBehindNAT,
		child: establishedChild{
			keys:           deriveChildKeyMaterial(h.channel.keys, h.childSelection.suite, slices.Concat(h.transcript.initiatorNonce, h.transcript.responderNonce)),
			inboundSPI:     h.inboundChildSPI,
			outboundSPI:    h.childSelection.peerSPI,
			localSelectors: responderSelectors.selectors,
			peerSelectors:  initiatorSelectors.selectors,
		},
	}, nil
}
