package ikev2

import (
	"crypto/hmac"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const clientInitRetryLimit = 5

type clientInitialChild struct {
	inboundSPI         uint32
	proposals          []proposal
	configuration      *configurationPayload
	initiatorSelectors *trafficSelectorPayload
	responderSelectors *trafficSelectorPayload
	initiatorIdentity  *identificationPayload
	identificationBody []byte
	requestedResponder *identificationPayload
	serverName         string
}

type clientAuthResponse struct {
	responderIdentity   *identificationPayload
	authentication      *authenticationPayload
	extensibleAuth      *extensibleAuthenticationPayload
	certificates        []*certificatePayload
	securityAssociation *securityAssociationPayload
	initiatorSelectors  *trafficSelectorPayload
	responderSelectors  *trafficSelectorPayload
	configuration       *configurationPayload
	mobikeSupported     bool
	noNATsAllowed       bool
	additionalAddresses []netip.Addr
}

type clientInitResponse struct {
	securityAssociation       *securityAssociationPayload
	keyExchange               *keyExchangePayload
	nonce                     *noncePayload
	cookie                    *notifyPayload
	invalidKeyExchange        *notifyPayload
	errorNotification         *notifyPayload
	fragmentationSupported    bool
	intermediateSupported     bool
	signatureHashes           []signatureHashAlgorithm
	signatureHashNotification bool
}

func (c *Client) establish(session *ikeSession, attemptOffset uint64) (TunnelConfiguration, error) {
	initialPort := c.options.Server.Port
	natTraversal := initialPort == c.options.NATTraversalPort
	if c.options.TCPEncapsulation {
		initialPort = c.options.TCPPort
		natTraversal = true
	}
	path, initialDestination, err := c.dialInitialPath(session, initialPort, natTraversal, attemptOffset)
	if err != nil {
		return TunnelConfiguration{}, err
	}
	session.path = path
	handshake := &ikeHandshake{}
	err = c.exchangeInit(session, handshake)
	if err != nil {
		return TunnelConfiguration{}, E.Cause(err, "exchange IKE_SA_INIT")
	}
	if !c.options.TCPEncapsulation && !natTraversal && session.peerSupportsNATT {
		destination := c.floatDestination(session, initialDestination)
		path, err = c.dialPath(session, destination, true)
		if err != nil {
			return TunnelConfiguration{}, err
		}
		oldPath := session.path
		session.path = path
		oldPath.close()
	}
	err = c.exchangeIntermediate(session, handshake)
	if err != nil {
		return TunnelConfiguration{}, E.Cause(err, "exchange IKE_INTERMEDIATE")
	}
	handshake.intermediateOctets = handshake.intermediate.signedOctetsSuffix(session.ike.nextLocalMessageID)
	request, err := c.newInitialChildRequest()
	if err != nil {
		return TunnelConfiguration{}, err
	}
	var response *clientAuthResponse
	switch {
	case c.eapUsername != nil || c.options.Authentication.EAPTLS:
		response, err = c.authenticateEAP(session, handshake, request)
	case c.certificateCredentials != nil:
		response, err = c.authenticateCertificate(session, handshake, request)
	default:
		response, err = c.authenticatePSK(session, handshake, request)
	}
	if err != nil {
		return TunnelConfiguration{}, err
	}
	return c.completeInitialChild(session, handshake, request, response)
}

func (c *Client) exchangeInit(session *ikeSession, handshake *ikeHandshake) error {
	initiatorSPI := generateIKESPI()
	group := transformIDDiffieHellmanCurve25519
	nonce := generateIKENonce()
	var cookie []byte
	keyExchange, err := newIKEDHKeyExchange(group)
	if err != nil {
		return err
	}
	var (
		requestPacket    []byte
		response         *ikeMessage
		responsePayloads clientInitResponse
	)
	for retryCount := 0; ; retryCount++ {
		proposals := buildDefaultIKEProposals(c.options.PostQuantum)
		var payloads []payloadBody
		if cookie != nil {
			payloads = append(payloads, &notifyPayload{notificationType: notificationTypeCookie, data: cookie})
		}
		payloads = append(payloads,
			&securityAssociationPayload{proposals: proposals},
			&keyExchangePayload{diffieHellmanGroup: uint16(group), keyExchangeData: keyExchange.encodedPublicKey},
			&noncePayload{nonce: nonce},
		)
		if c.serverTrust != nil {
			payloads = append(payloads, buildSignatureHashAlgorithmsNotification())
		}
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeIKEv2FragmentationSupported})
		if c.options.PostQuantum != PostQuantumKeyExchangeDisabled {
			payloads = append(payloads, &notifyPayload{notificationType: notificationTypeIntermediateExchangeSupported})
		}
		payloads = append(payloads, buildNATDetectionPayloads(initiatorSPI, 0, session.path.localAddress(), session.path.peerAddress())...)
		request := &ikeMessage{
			header: ikeHeader{
				initiatorSPI: initiatorSPI,
				exchangeType: exchangeTypeIKESAInit,
				flags:        ikeFlagInitiator,
			},
			payloads: payloads,
		}
		requestPacket = request.marshalBinary()
		response, err = c.exchangeInitPacket(session, initiatorSPI, requestPacket)
		if err != nil {
			return err
		}
		responsePayloads, err = extractClientInitResponse(response)
		if err != nil {
			return err
		}
		if responsePayloads.cookie != nil || responsePayloads.invalidKeyExchange != nil {
			if retryCount >= clientInitRetryLimit {
				return E.New("IKE_SA_INIT retry limit exceeded")
			}
			if responsePayloads.cookie != nil {
				cookie = responsePayloads.cookie.data
			}
			if responsePayloads.invalidKeyExchange != nil {
				group = transformID(binary.BigEndian.Uint16(responsePayloads.invalidKeyExchange.data))
				if !cryptoDiffieHellmanAllowed(group) {
					return E.Extend(errNegotiationFailed, "peer requested unsupported DH group ", uint16(group))
				}
				keyExchange, err = newIKEDHKeyExchange(group)
				if err != nil {
					return err
				}
			}
			continue
		}
		return c.completeInit(session, handshake, keyExchange, requestPacket, nonce, proposals, response, responsePayloads)
	}
}

func (c *Client) exchangeInitPacket(session *ikeSession, initiatorSPI uint64, request []byte) (*ikeMessage, error) {
	path := session.path
	_, reliable := path.(*tcpPath)
	for attempt, delay := range session.runtime.retransmissionDelays {
		if attempt == 0 || !reliable {
			session.writeIKE(path, [][]byte{request})
		}
		session.timer.Reset(delay)
	wait:
		for {
			select {
			case <-session.ctx.Done():
				return nil, session.ctx.Err()
			case <-session.timer.C:
				break wait
			case <-session.inbox.ready:
				event, loaded := session.inbox.pop()
				if !loaded {
					continue
				}
				if event.kind == sessionEventPathFailed && event.path == path {
					event.release()
					return nil, E.Cause(event.err, "read IKEv2 path")
				}
				if event.kind != sessionEventIKE {
					event.release()
					continue
				}
				response, err := parseIKEMessage(event.buffer.Bytes())
				event.release()
				if err != nil {
					session.logger.DebugContext(session.ctx, "discard invalid IKE_SA_INIT response: ", err)
					continue
				}
				if response.header.exchangeType == exchangeTypeIKESAInit && response.header.flags&ikeFlagResponse != 0 &&
					response.header.initiatorSPI == initiatorSPI {
					return response, nil
				}
			}
		}
	}
	return nil, errRetransmissionExhausted
}

func extractClientInitResponse(response *ikeMessage) (clientInitResponse, error) {
	var payloads clientInitResponse
	for _, payload := range response.payloads {
		switch body := payload.(type) {
		case *securityAssociationPayload:
			if payloads.securityAssociation != nil {
				return payloads, E.New("multiple SA payloads in IKE_SA_INIT response")
			}
			payloads.securityAssociation = body
		case *keyExchangePayload:
			if payloads.keyExchange != nil {
				return payloads, E.New("multiple KE payloads in IKE_SA_INIT response")
			}
			payloads.keyExchange = body
		case *noncePayload:
			if payloads.nonce != nil {
				return payloads, E.New("multiple nonce payloads in IKE_SA_INIT response")
			}
			payloads.nonce = body
		case *notifyPayload:
			if body.notificationType < 16384 && body.notificationType != notificationTypeInvalidKEPayload && payloads.errorNotification == nil {
				payloads.errorNotification = body
			}
			switch body.notificationType {
			case notificationTypeCookie:
				payloads.cookie = body
			case notificationTypeInvalidKEPayload:
				payloads.invalidKeyExchange = body
			case notificationTypeIKEv2FragmentationSupported:
				payloads.fragmentationSupported = true
			case notificationTypeIntermediateExchangeSupported:
				payloads.intermediateSupported = true
			case notificationTypeSignatureHashAlgorithms:
				signatureHashes, err := parseSignatureHashAlgorithmsNotification(body)
				if err != nil {
					return payloads, err
				}
				payloads.signatureHashes = signatureHashes
				payloads.signatureHashNotification = true
			}
		}
	}
	if payloads.errorNotification != nil {
		return payloads, clientNotificationError(payloads.errorNotification)
	}
	if payloads.cookie != nil && payloads.invalidKeyExchange != nil {
		return payloads, E.New("IKE_SA_INIT response combines COOKIE and INVALID_KE_PAYLOAD")
	}
	return payloads, nil
}

func (c *Client) completeInit(
	session *ikeSession,
	handshake *ikeHandshake,
	keyExchange *ikeDHKeyExchange,
	requestPacket []byte,
	nonce []byte,
	proposals []proposal,
	response *ikeMessage,
	payloads clientInitResponse,
) error {
	if payloads.securityAssociation == nil || payloads.keyExchange == nil || payloads.nonce == nil {
		return E.New("IKE_SA_INIT response is missing SA, KE, or nonce")
	}
	if response.header.responderSPI == 0 {
		return E.New("invalid IKE_SA_INIT response SPI")
	}
	if transformID(payloads.keyExchange.diffieHellmanGroup) != keyExchange.group {
		return E.New("IKE_SA_INIT response KE group does not match request")
	}
	suite, err := verifyIKEProposalSelection(proposals, payloads.securityAssociation.proposals, keyExchange.group)
	if err != nil {
		return E.Cause(err, "verify IKE proposal selection")
	}
	if suite.additionalKeyExchange != transformIDKeyExchangeNone && !payloads.intermediateSupported {
		return E.New("peer selected an additional key exchange without INTERMEDIATE_EXCHANGE_SUPPORTED")
	}
	if c.options.PostQuantum == PostQuantumKeyExchangeRequired && suite.additionalKeyExchange == transformIDKeyExchangeNone {
		return E.Extend(errNegotiationFailed, "peer declined the required post-quantum key exchange")
	}
	sharedSecret, err := keyExchange.sharedSecret(payloads.keyExchange.keyExchangeData)
	if err != nil {
		return E.Cause(err, "compute IKE shared secret")
	}
	keys := deriveIKEKeyMaterial(suite, nonce, payloads.nonce.nonce, sharedSecret, response.header.initiatorSPI, response.header.responderSPI)
	sa, err := newIKESA(response.header.initiatorSPI, response.header.responderSPI, true, keys, payloads.fragmentationSupported)
	if err != nil {
		return err
	}
	sa.nextLocalMessageID = 1
	session.ike = sa
	if c.options.TCPEncapsulation {
		session.peerSupportsNATT = true
	} else {
		session.peerSupportsNATT, session.localBehindNAT, session.remoteBehindNAT = detectNAT(
			response.header.initiatorSPI,
			response.header.responderSPI,
			response.payloads,
			session.path.localAddress(),
			session.path.peerAddress(),
		)
	}
	handshake.initRequest = requestPacket
	handshake.initResponse = response.raw
	handshake.initiatorNonce = nonce
	handshake.responderNonce = payloads.nonce.nonce
	handshake.peerSignatureHashes = payloads.signatureHashes
	handshake.peerSignatureHashNotification = payloads.signatureHashNotification
	return nil
}

func (c *Client) exchangeProtected(session *ikeSession, exchange exchangeType, payloads []payloadBody) (*ikeProtectedMessage, *ikeProtectedMessage, error) {
	sa := session.ike
	request, err := session.sendRequest(sa, exchange, payloads)
	if err != nil {
		return nil, nil, err
	}
	path := session.path
	_, reliable := path.(*tcpPath)
	for {
		session.timer.Reset(time.Until(sa.pending.retransmitAt))
		select {
		case <-session.ctx.Done():
			return nil, nil, session.ctx.Err()
		case <-session.timer.C:
			sa.pending.attempt++
			if sa.pending.attempt >= len(session.runtime.retransmissionDelays) {
				return nil, nil, errRetransmissionExhausted
			}
			if !reliable {
				session.writeIKE(path, sa.pending.packets)
			}
			sa.pending.retransmitAt = time.Now().Add(session.runtime.retransmissionDelays[sa.pending.attempt])
		case <-session.inbox.ready:
			event, loaded := session.inbox.pop()
			if !loaded {
				continue
			}
			if event.kind == sessionEventPathFailed && event.path == path {
				event.release()
				return nil, nil, E.Cause(event.err, "read IKEv2 path")
			}
			if event.kind != sessionEventIKE {
				event.release()
				continue
			}
			packet := event.buffer.Bytes()
			header, headerError := parseIKEHeader(packet)
			if headerError != nil || header.flags&ikeFlagResponse == 0 || !sa.matches(header) ||
				header.messageID != sa.pending.messageID || header.exchangeType != exchange {
				event.release()
				continue
			}
			response, openError := sa.open(packet, header)
			event.release()
			if openError != nil {
				session.logger.DebugContext(session.ctx, "discard unauthenticated or invalid IKE response: ", openError)
				continue
			}
			if response == nil {
				continue
			}
			sa.pending = nil
			sa.nextLocalMessageID++
			return request, response, nil
		}
	}
}

func (c *Client) exchangeIntermediate(session *ikeSession, handshake *ikeHandshake) error {
	sa := session.ike
	method := sa.keys.suite.additionalKeyExchange
	if method == transformIDKeyExchangeNone {
		return nil
	}
	keyExchange, err := newIKEKeyEncapsulationInitiator(method)
	if err != nil {
		return err
	}
	request, response, err := c.exchangeProtected(session, exchangeTypeIKEIntermediate, []payloadBody{&keyExchangePayload{
		diffieHellmanGroup: uint16(method),
		keyExchangeData:    keyExchange.keyExchangeData,
	}})
	if err != nil {
		return err
	}
	notification := errorNotification(response.payloads)
	if notification != nil {
		return clientNotificationError(notification)
	}
	peerKeyExchange, _ := common.Find(response.payloads, func(payload payloadBody) bool {
		body, loaded := payload.(*keyExchangePayload)
		return loaded && transformID(body.diffieHellmanGroup) == method
	}).(*keyExchangePayload)
	if peerKeyExchange == nil {
		return E.New("IKE_INTERMEDIATE response is missing the KE payload for method ", uint16(method))
	}
	handshake.intermediate.accumulate(sa.keys, request, response)
	sharedSecret, err := keyExchange.decapsulate(peerKeyExchange.keyExchangeData)
	if err != nil {
		return err
	}
	sa.keys = deriveIntermediateIKEKeyMaterial(sa.keys, sharedSecret, handshake.initiatorNonce, handshake.responderNonce, sa.initiatorSPI, sa.responderSPI)
	sa.cipher, err = newIKESKCipher(sa.keys, true)
	return err
}

func (c *Client) newInitialChildRequest() (*clientInitialChild, error) {
	request := &clientInitialChild{inboundSPI: generateChildSPI()}
	request.proposals = buildDefaultInitialChildProposals(request.inboundSPI)
	request.configuration = buildConfigurationRequest()
	allSelectors := common.Map([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, trafficSelectorForPrefix)
	request.initiatorSelectors = &trafficSelectorPayload{kind: payloadTypeTrafficSelectorInitiator, selectors: allSelectors}
	request.responderSelectors = &trafficSelectorPayload{kind: payloadTypeTrafficSelectorResponder, selectors: allSelectors}
	var err error
	switch {
	case c.certificateCredentials != nil:
		request.initiatorIdentity, err = buildCertificateLocalIdentity(c.certificateCredentials.Leaf, c.options.LocalID, payloadTypeIdentificationInitiator)
		if err != nil {
			return nil, E.Cause(err, "derive client certificate identity")
		}
	case c.options.LocalID == "" && c.eapUsername != nil:
		request.initiatorIdentity = &identificationPayload{
			kind:               payloadTypeIdentificationInitiator,
			identificationType: identificationTypeFQDN,
			data:               c.eapUsername,
		}
		if slices.Contains(c.eapUsername, '@') {
			request.initiatorIdentity.identificationType = identificationTypeRFC822
		}
		if validateIdentificationSemantics(request.initiatorIdentity) != nil {
			request.initiatorIdentity.identificationType = identificationTypeKeyID
		}
	default:
		request.initiatorIdentity, err = buildIdentificationPayload(payloadTypeIdentificationInitiator, c.options.LocalID, netip.Addr{})
		if err != nil {
			return nil, err
		}
	}
	request.identificationBody = request.initiatorIdentity.marshalPayloadBody()
	if c.options.RemoteID != "" {
		request.requestedResponder, err = buildIdentificationPayload(payloadTypeIdentificationResponder, c.options.RemoteID, netip.Addr{})
		if err != nil {
			return nil, err
		}
	} else {
		request.serverName = c.options.Server.AddrString()
	}
	return request, nil
}

func (request *clientInitialChild) childPayloads() []payloadBody {
	return []payloadBody{
		&securityAssociationPayload{proposals: request.proposals},
		request.initiatorSelectors,
		request.responderSelectors,
		request.configuration,
	}
}

func (request *clientInitialChild) identityPayloads() []payloadBody {
	payloads := []payloadBody{request.initiatorIdentity}
	if request.requestedResponder != nil {
		payloads = append(payloads, request.requestedResponder)
	}
	return payloads
}

func (c *Client) exchangeAuth(session *ikeSession, payloads []payloadBody, withIdentity bool) (*ikeProtectedMessage, *clientAuthResponse, error) {
	if withIdentity {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeInitialContact})
		if session.peerSupportsNATT {
			payloads = append(payloads, &notifyPayload{notificationType: notificationTypeMOBIKESupported})
		}
	}
	_, response, err := c.exchangeProtected(session, exchangeTypeIKEAuth, payloads)
	if err != nil {
		return nil, nil, E.Cause(err, "exchange IKE_AUTH")
	}
	authResponse, err := extractClientAuthResponse(response.payloads)
	if err != nil {
		return nil, nil, err
	}
	notification := errorNotification(response.payloads)
	if notification != nil {
		return nil, nil, clientNotificationError(notification)
	}
	if findNotification(response.payloads, notificationTypeUseTransportMode) != nil {
		return nil, nil, E.Extend(errNegotiationFailed, "peer selected transport mode")
	}
	if authResponse.noNATsAllowed {
		session.peerNoNATsAllowed = true
		if session.localBehindNAT || session.remoteBehindNAT {
			return nil, nil, E.Extend(errNegotiationFailed, "peer disallowed NAT on a NATed path")
		}
	}
	if authResponse.mobikeSupported && session.peerSupportsNATT {
		session.mobike = true
	}
	if len(authResponse.additionalAddresses) != 0 {
		session.peerAdditionalAddresses = authResponse.additionalAddresses
	}
	return response, authResponse, nil
}

func extractClientAuthResponse(payloads []payloadBody) (*clientAuthResponse, error) {
	response := &clientAuthResponse{}
	var replaceAdditionalAddresses bool
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *identificationPayload:
			if body.kind != payloadTypeIdentificationResponder {
				continue
			}
			if response.responderIdentity != nil {
				return nil, E.New("multiple responder identities in IKE_AUTH response")
			}
			response.responderIdentity = body
		case *authenticationPayload:
			if response.authentication != nil {
				return nil, E.New("multiple authentication payloads in IKE_AUTH response")
			}
			response.authentication = body
		case *extensibleAuthenticationPayload:
			if response.extensibleAuth != nil {
				return nil, E.New("multiple EAP payloads in IKE_AUTH response")
			}
			response.extensibleAuth = body
		case *certificatePayload:
			if len(response.certificates) >= maxIKECertificateChainLength {
				return nil, E.New("IKE_AUTH certificate chain exceeds limit")
			}
			response.certificates = append(response.certificates, body)
		case *securityAssociationPayload:
			if response.securityAssociation != nil {
				return nil, E.New("multiple SA payloads in IKE_AUTH response")
			}
			response.securityAssociation = body
		case *trafficSelectorPayload:
			if body.kind == payloadTypeTrafficSelectorInitiator {
				if response.initiatorSelectors != nil {
					return nil, E.New("multiple TSi payloads in IKE_AUTH response")
				}
				response.initiatorSelectors = body
			} else {
				if response.responderSelectors != nil {
					return nil, E.New("multiple TSr payloads in IKE_AUTH response")
				}
				response.responderSelectors = body
			}
		case *configurationPayload:
			if response.configuration != nil {
				return nil, E.New("multiple configuration payloads in IKE_AUTH response")
			}
			response.configuration = body
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeMOBIKESupported:
				response.mobikeSupported = true
			case notificationTypeNoNATsAllowed:
				response.noNATsAllowed = true
			case notificationTypeAdditionalIPv4Address:
				address := netip.AddrFrom4([4]byte(body.data))
				if !replaceAdditionalAddresses {
					replaceAdditionalAddresses = true
				}
				if !slices.Contains(response.additionalAddresses, address) {
					response.additionalAddresses = append(response.additionalAddresses, address)
				}
			case notificationTypeAdditionalIPv6Address:
				address := netip.AddrFrom16([16]byte(body.data)).Unmap()
				if !replaceAdditionalAddresses {
					replaceAdditionalAddresses = true
				}
				if !slices.Contains(response.additionalAddresses, address) {
					response.additionalAddresses = append(response.additionalAddresses, address)
				}
			case notificationTypeNoAdditionalAddresses:
				replaceAdditionalAddresses = true
				response.additionalAddresses = nil
			}
		}
	}
	return response, nil
}

func clientNotificationError(notification *notifyPayload) error {
	switch notification.notificationType {
	case notificationTypeAuthenticationFailed:
		return ErrClientAuthenticationFailed
	case notificationTypeTemporaryFailure:
		return E.New("peer notification TEMPORARY_FAILURE")
	case notificationTypeInternalAddressFailure:
		return E.New("peer notification INTERNAL_ADDRESS_FAILURE")
	case notificationTypeNoAdditionalSAs:
		return E.New("peer notification NO_ADDITIONAL_SAS")
	default:
		return E.Extend(errNegotiationFailed, "peer notification ", uint16(notification.notificationType))
	}
}

func verifyClientResponderIdentity(expected *identificationPayload, received *identificationPayload) error {
	if received == nil {
		return E.New("IKE_AUTH response is missing the responder identity")
	}
	err := validateIdentificationSemantics(received)
	if err != nil {
		return err
	}
	if expected == nil {
		return nil
	}
	identitiesEqual, err := equalIdentifications(expected, received)
	if err != nil {
		return err
	}
	if !identitiesEqual {
		return E.New("unexpected responder identity")
	}
	return nil
}

func (c *Client) verifyServerCertificate(handshake *ikeHandshake, keys *ikeKeyMaterial, request *clientInitialChild, response *clientAuthResponse) error {
	if response.authentication == nil || len(response.certificates) == 0 {
		return E.Extend(ErrClientAuthenticationFailed, "IKE_AUTH response is missing responder certificate authentication")
	}
	err := verifyClientResponderIdentity(request.requestedResponder, response.responderIdentity)
	if err != nil {
		return E.Cause1(ErrClientAuthenticationFailed, err)
	}
	serverCertificate, err := verifyPeerCertificate(response.certificates, c.serverTrust, response.responderIdentity, request.serverName, x509.ExtKeyUsageServerAuth, c.options.Time)
	if err != nil {
		return E.Cause1(ErrClientAuthenticationFailed, err)
	}
	responderIdentityBody := response.responderIdentity.marshalPayloadBody()
	_, err = verifyCertificateAuthentication(serverCertificate, handshake.signedOctets(keys, false, responderIdentityBody), response.authentication, handshake.peerSignatureHashNotification)
	if err != nil {
		return E.Cause1(ErrClientAuthenticationFailed, err)
	}
	return nil
}

func (c *Client) verifyServerPSK(handshake *ikeHandshake, keys *ikeKeyMaterial, request *clientInitialChild, response *clientAuthResponse, psk []byte) error {
	if response.authentication == nil {
		return E.Extend(ErrClientAuthenticationFailed, "IKE_AUTH response is missing responder authentication")
	}
	if response.authentication.method != authenticationMethodSharedKey {
		return E.Extend(ErrClientAuthenticationFailed, "peer used authentication method ", uint8(response.authentication.method))
	}
	err := verifyClientResponderIdentity(request.requestedResponder, response.responderIdentity)
	if err != nil {
		return E.Cause1(ErrClientAuthenticationFailed, err)
	}
	responderIdentityBody := response.responderIdentity.marshalPayloadBody()
	if !hmac.Equal(computePSKAuthentication(keys.suite.pseudorandom, psk, handshake.signedOctets(keys, false, responderIdentityBody)), response.authentication.authenticationData) {
		return E.Extend(ErrClientAuthenticationFailed, "invalid IKE PSK authentication")
	}
	return nil
}

func (c *Client) authenticatePSK(session *ikeSession, handshake *ikeHandshake, request *clientInitialChild) (*clientAuthResponse, error) {
	keys := session.ike.keys
	psk := c.options.Authentication.PresharedKey
	payloads := append(request.identityPayloads(), &authenticationPayload{
		method:             authenticationMethodSharedKey,
		authenticationData: computePSKAuthentication(keys.suite.pseudorandom, psk, handshake.signedOctets(keys, true, request.identificationBody)),
	})
	_, response, err := c.exchangeAuth(session, append(payloads, request.childPayloads()...), true)
	if err != nil {
		return nil, err
	}
	err = c.verifyServerPSK(handshake, keys, request, response, psk)
	if err != nil {
		return nil, err
	}
	return response, nil
}

func (c *Client) authenticateCertificate(session *ikeSession, handshake *ikeHandshake, request *clientInitialChild) (*clientAuthResponse, error) {
	keys := session.ike.keys
	authentication, err := signCertificateAuthentication(c.certificateCredentials, handshake.signedOctets(keys, true, request.identificationBody),
		handshake.peerSignatureHashes, handshake.peerSignatureHashNotification, rsaSignaturePaddingPKCS1)
	if err != nil {
		return nil, err
	}
	payloads := []payloadBody{request.initiatorIdentity}
	payloads = append(payloads, buildCertificatePayloads(c.certificateCredentials)...)
	payloads = append(payloads, buildCertificateRequestPayload(c.serverTrust))
	if request.requestedResponder != nil {
		payloads = append(payloads, request.requestedResponder)
	}
	payloads = append(payloads, authentication)
	_, response, err := c.exchangeAuth(session, append(payloads, request.childPayloads()...), true)
	if err != nil {
		return nil, err
	}
	if response.extensibleAuth != nil {
		return nil, E.Extend(ErrClientAuthenticationFailed, "certificate IKE_AUTH response contains EAP")
	}
	err = c.verifyServerCertificate(handshake, keys, request, response)
	if err != nil {
		return nil, err
	}
	return response, nil
}

func (c *Client) newEAPMethod(request *clientInitialChild) eapClientMethod {
	if c.eapUsername != nil {
		return &eapMSCHAPv2Client{username: c.eapUsername, passwordHash: c.eapPasswordHash}
	}
	identity := c.certificateCredentials.Leaf.Subject.CommonName
	if c.options.LocalID != "" || identity == "" {
		identity = identificationText(request.initiatorIdentity)
	}
	roots := c.serverTrust.roots
	timeFunc := c.options.Time
	return &eapTLSClient{
		configuration: &tls.Config{
			Certificates:       []tls.Certificate{*c.certificateCredentials},
			InsecureSkipVerify: true,
			Time:               timeFunc,
			VerifyConnection: func(state tls.ConnectionState) error {
				return verifyEAPTLSServerCertificate(state.PeerCertificates, roots, request.requestedResponder, request.serverName, timeFunc)
			},
			MinVersion: tls.VersionTLS12,
		},
		identity: []byte(identity),
	}
}

func (c *Client) authenticateEAP(session *ikeSession, handshake *ikeHandshake, request *clientInitialChild) (*clientAuthResponse, error) {
	keys := session.ike.keys
	payloads := append(request.identityPayloads(), buildCertificateRequestPayload(c.serverTrust))
	_, response, err := c.exchangeAuth(session, append(payloads, request.childPayloads()...), true)
	if err != nil {
		return nil, err
	}
	err = c.verifyServerCertificate(handshake, keys, request, response)
	if err != nil {
		return nil, err
	}
	responderIdentity := response.responderIdentity
	method := c.newEAPMethod(request)
	defer method.close()
	var (
		eapResponse []byte
		complete    bool
	)
	for {
		if response.extensibleAuth == nil {
			return nil, E.Extend(ErrClientAuthenticationFailed, "IKE_AUTH response is missing EAP")
		}
		eapResponse, complete, err = method.process(response.extensibleAuth.packet)
		if err != nil {
			return nil, E.Cause1(ErrClientAuthenticationFailed, err)
		}
		if complete {
			break
		}
		_, response, err = c.exchangeAuth(session, []payloadBody{&extensibleAuthenticationPayload{packet: eapResponse}}, false)
		if err != nil {
			return nil, err
		}
	}
	msk := method.masterSessionKey()
	_, response, err = c.exchangeAuth(session, []payloadBody{&authenticationPayload{
		method:             authenticationMethodSharedKey,
		authenticationData: computePSKAuthentication(keys.suite.pseudorandom, msk, handshake.signedOctets(keys, true, request.identificationBody)),
	}}, false)
	if err != nil {
		return nil, err
	}
	response.responderIdentity = responderIdentity
	err = c.verifyServerPSK(handshake, keys, request, response, msk)
	if err != nil {
		return nil, err
	}
	return response, nil
}

func (c *Client) completeInitialChild(session *ikeSession, handshake *ikeHandshake, request *clientInitialChild, response *clientAuthResponse) (TunnelConfiguration, error) {
	if response.securityAssociation == nil || response.initiatorSelectors == nil || response.responderSelectors == nil || response.configuration == nil {
		return TunnelConfiguration{}, E.Extend(errNegotiationFailed, "final IKE_AUTH response is missing Child SA or configuration payloads")
	}
	childSuite, outboundSPI, err := verifyInitialChildProposalSelection(request.proposals, response.securityAssociation.proposals)
	if err != nil {
		return TunnelConfiguration{}, E.Cause1(errNegotiationFailed, E.Cause(err, "verify initial Child SA proposal selection"))
	}
	err = validateTrafficSelectorSelection(request.initiatorSelectors, response.initiatorSelectors)
	if err != nil {
		return TunnelConfiguration{}, E.Cause1(errNegotiationFailed, E.Cause(err, "verify selected initiator traffic selectors"))
	}
	err = validateTrafficSelectorSelection(request.responderSelectors, response.responderSelectors)
	if err != nil {
		return TunnelConfiguration{}, E.Cause1(errNegotiationFailed, E.Cause(err, "verify selected responder traffic selectors"))
	}
	values, err := parseConfigurationReply(request.configuration, response.configuration)
	if err != nil {
		return TunnelConfiguration{}, E.Cause1(errNegotiationFailed, E.Cause(err, "parse IKE configuration reply"))
	}
	localSelectors, err := narrowTrafficSelectors(response.initiatorSelectors, common.Map(values.addresses, func(address netip.Prefix) trafficSelector {
		return trafficSelectorForPrefix(netip.PrefixFrom(address.Addr(), address.Addr().BitLen()))
	}), payloadTypeTrafficSelectorInitiator)
	if err != nil {
		return TunnelConfiguration{}, E.Cause1(errNegotiationFailed, E.Cause(err, "bind initiator traffic selectors to assigned addresses"))
	}
	responderRanges := compileTrafficSelectors(response.responderSelectors.selectors)
	if len(compileTrafficSelectors(localSelectors.selectors)) == 0 || len(responderRanges) == 0 {
		return TunnelConfiguration{}, E.Extend(errNegotiationFailed, "negotiated traffic selectors restrict protocols or ports")
	}
	routes := values.routes
	if len(routes) == 0 {
		routes = common.Uniq(common.FlatMap(response.responderSelectors.selectors, trafficSelectorPrefixes))
	} else {
		for _, route := range routes {
			routeSelector := trafficSelectorForPrefix(route)
			if !slices.ContainsFunc(response.responderSelectors.selectors, func(selector trafficSelector) bool {
				return trafficSelectorContains(selector, routeSelector)
			}) {
				return TunnelConfiguration{}, E.Extend(errNegotiationFailed, "configuration route is outside negotiated traffic selectors: ", route)
			}
		}
	}
	hasIPv4 := slices.ContainsFunc(values.addresses, func(address netip.Prefix) bool { return address.Addr().Is4() })
	hasIPv6 := slices.ContainsFunc(values.addresses, func(address netip.Prefix) bool { return address.Addr().Is6() })
	routes = common.Filter(routes, func(route netip.Prefix) bool {
		return route.Addr().Is4() && hasIPv4 || route.Addr().Is6() && hasIPv6
	})
	dns := common.Filter(values.dns, func(address netip.Addr) bool {
		return (address.Is4() && hasIPv4 || address.Is6() && hasIPv6) && addressRangesContain(responderRanges, address)
	})
	searchDomains := values.searchDomains
	if len(dns) == 0 {
		searchDomains = nil
	}
	seed := slices.Concat(handshake.initiatorNonce, handshake.responderNonce)
	child, err := session.newChildSA(session.ike.keys, childSuite, 0, seed, true, request.inboundSPI, outboundSPI, localSelectors.selectors, response.responderSelectors.selectors)
	if err != nil {
		return TunnelConfiguration{}, err
	}
	now := time.Now()
	session.lastInbound = now
	session.keepaliveAt = now.Add(natKeepaliveInterval)
	session.natMappingProbe = true
	session.scheduleIKELifetime()
	session.child = child
	session.updateMTU()
	session.scheduleChildLifetime()
	c.raiseOuterHeadroom(session.path.outerFrontHeadroom(), session.path.outerRearHeadroom())
	configuration := TunnelConfiguration{
		MTU:           uint32(session.mtu),
		FrontHeadroom: c.FrontHeadroom(),
		RearHeadroom:  c.RearHeadroom(),
		Addresses:     values.addresses,
		Routes:        routes,
		DNS:           dns,
		SearchDomains: searchDomains,
	}
	session.tunnelConfiguration = configuration
	return session.cloneTunnelConfiguration(), nil
}
