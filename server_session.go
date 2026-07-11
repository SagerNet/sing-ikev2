package ikev2

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/x509"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type responderState struct {
	cancel                context.CancelFunc
	halfOpenKey           serverHalfOpenKey
	expiresAt             time.Time
	initRequest           []byte
	initResponse          []byte
	handshake             ikeHandshake
	pendingKeyExchange    transformID
	authenticationStarted bool
	eap                   *serverEAPState
	addresses             []netip.Prefix
	identity              string
}

type serverEAPState struct {
	method           eapServerMethod
	initiatorID      *identificationPayload
	responderID      *identificationPayload
	childRequest     serverAuthPayloads
	masterSessionKey []byte
	identity         string
}

type serverInitPayloads struct {
	securityAssociation       *securityAssociationPayload
	keyExchange               *keyExchangePayload
	nonce                     *noncePayload
	cookie                    *notifyPayload
	signatureHashes           []signatureHashAlgorithm
	signatureHashNotification bool
	fragmentationSupported    bool
	intermediateSupported     bool
}

type serverAuthPayloads struct {
	initiatorID         *identificationPayload
	requestedResponder  *identificationPayload
	authentication      *authenticationPayload
	extensibleAuth      *extensibleAuthenticationPayload
	certificates        []*certificatePayload
	configuration       *configurationPayload
	securityAssociation *securityAssociationPayload
	initiatorSelectors  *trafficSelectorPayload
	responderSelectors  *trafficSelectorPayload
	transportMode       bool
	mobikeSupported     bool
	noNATsAllowed       bool
	initialContact      bool
}

func extractServerInitPayloads(payloads []payloadBody) (serverInitPayloads, error) {
	var result serverInitPayloads
	for payloadIndex, payload := range payloads {
		switch body := payload.(type) {
		case *securityAssociationPayload:
			if result.securityAssociation != nil {
				return result, E.New("multiple SA payloads in IKE_SA_INIT request")
			}
			result.securityAssociation = body
		case *keyExchangePayload:
			if result.keyExchange != nil {
				return result, E.New("multiple KE payloads in IKE_SA_INIT request")
			}
			result.keyExchange = body
		case *noncePayload:
			if result.nonce != nil {
				return result, E.New("multiple nonce payloads in IKE_SA_INIT request")
			}
			result.nonce = body
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeCookie:
				if payloadIndex == 0 {
					result.cookie = body
				}
			case notificationTypeSignatureHashAlgorithms:
				signatureHashes, err := parseSignatureHashAlgorithmsNotification(body)
				if err != nil {
					return result, err
				}
				result.signatureHashes = signatureHashes
				result.signatureHashNotification = true
			case notificationTypeIKEv2FragmentationSupported:
				result.fragmentationSupported = true
			case notificationTypeIntermediateExchangeSupported:
				result.intermediateSupported = true
			}
		}
	}
	if result.securityAssociation == nil || result.keyExchange == nil || result.nonce == nil {
		return result, E.New("IKE_SA_INIT is missing SA, KE, or nonce")
	}
	return result, nil
}

func (s *Server) sendStatelessInitialResponse(request *ikeMessage, notification *notifyPayload, path ikePath) {
	response := (&ikeMessage{
		header: ikeHeader{
			initiatorSPI: request.header.initiatorSPI,
			exchangeType: exchangeTypeIKESAInit,
			flags:        ikeFlagResponse,
		},
		payloads: []payloadBody{notification},
	}).marshalBinary()
	if len(response) > len(request.raw) {
		return
	}
	err := path.writeIKE([][]byte{response})
	if err != nil {
		s.options.Logger.DebugContext(s.ctx, "write stateless IKE_SA_INIT response: ", err)
	}
}

func (s *Server) handleInitialPacket(buffer *buf.Buffer, header ikeHeader, path ikePath) {
	peer := path.peerAddress()
	source := sourcePrefix(peer.Addr())
	key := serverHalfOpenKey{initiatorSPI: header.initiatorSPI, peer: peer}
	s.sessionAccess.RLock()
	session := s.halfOpen[key]
	halfOpenCount := len(s.halfOpen)
	sourceCount := len(s.halfOpenBySource[source])
	s.sessionAccess.RUnlock()
	if session != nil {
		session.post(sessionEvent{kind: sessionEventIKE, buffer: buffer, path: path})
		return
	}
	defer buffer.Release()
	if halfOpenCount >= serverHalfOpenLimit {
		s.options.Logger.DebugContext(s.ctx, "discard IKE_SA_INIT from ", peer, ": too many half-open IKE SAs")
		return
	}
	message, err := parseIKEMessage(buffer.Bytes())
	if err != nil {
		s.options.Logger.DebugContext(s.ctx, "discard invalid IKE_SA_INIT from ", peer, ": ", err)
		return
	}
	payloads, err := extractServerInitPayloads(message.payloads)
	if err != nil {
		s.options.Logger.DebugContext(s.ctx, "discard invalid IKE_SA_INIT from ", peer, ": ", err)
		return
	}
	if halfOpenCount >= cookieHalfOpenThreshold || sourceCount >= cookieSourceHalfOpenThreshold {
		if payloads.cookie == nil || !s.cookies.verify(payloads.cookie.data, payloads.nonce.nonce, peer.Addr(), header.initiatorSPI) {
			s.sendStatelessInitialResponse(message, &notifyPayload{
				notificationType: notificationTypeCookie,
				data:             s.cookies.generate(payloads.nonce.nonce, peer.Addr(), header.initiatorSPI),
			}, path)
			return
		}
	}
	postQuantum := s.options.PostQuantum
	if !payloads.intermediateSupported {
		if postQuantum == PostQuantumKeyExchangeRequired {
			s.sendStatelessInitialResponse(message, &notifyPayload{notificationType: notificationTypeNoProposalChosen}, path)
			return
		}
		postQuantum = PostQuantumKeyExchangeDisabled
	}
	selectedProposal, suite, err := selectIKEProposal(payloads.securityAssociation.proposals, transformID(payloads.keyExchange.diffieHellmanGroup), postQuantum)
	if err != nil {
		notification := &notifyPayload{notificationType: notificationTypeNoProposalChosen}
		if invalidKeyExchange, loaded := E.Cast[*invalidKeyExchangeError](err); loaded {
			notification = buildInvalidKeyExchangeNotification(invalidKeyExchange.group)
		} else {
			now := time.Now().UnixNano()
			loggedAt := s.rejectLoggedAt.Load()
			if now-loggedAt >= int64(serverRejectLogInterval) && s.rejectLoggedAt.CompareAndSwap(loggedAt, now) {
				s.options.Logger.WarnContext(s.ctx, "reject IKE_SA_INIT from ", peer, ": ", err)
			} else {
				s.options.Logger.DebugContext(s.ctx, "reject IKE_SA_INIT from ", peer, ": ", err)
			}
		}
		s.sendStatelessInitialResponse(message, notification, path)
		return
	}
	s.sessionAccess.Lock()
	if s.halfOpen[key] != nil || s.ctx.Err() != nil {
		s.sessionAccess.Unlock()
		return
	}
	tcp, isTCP := path.(*tcpPath)
	if isTCP {
		if _, active := s.tcpConnections[tcp]; !active || tcp.closed.Load() {
			s.sessionAccess.Unlock()
			return
		}
	}
	if source.IsValid() {
		for len(s.halfOpenBySource[source]) >= serverSourceHalfOpenLimit {
			oldest := s.halfOpenBySource[source][0]
			s.removeHalfOpenLocked(oldest)
			oldest.responder.cancel()
		}
	}
	if len(s.halfOpen) >= serverHalfOpenLimit {
		s.sessionAccess.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(s.ctx)
	session = newIKESession(ctx, s.options.Logger, postQuantum, s.runtime)
	session.server = s
	session.cancel = cancel
	session.path = path
	session.serverIKESPIs = make(map[uint64]struct{})
	session.serverChildSPIs = make(map[uint32]struct{})
	session.responder = &responderState{
		cancel:      cancel,
		halfOpenKey: key,
		expiresAt:   time.Now().Add(serverHalfOpenTimeout),
	}
	if isTCP {
		if tcp.sessions == nil {
			tcp.sessions = make(map[*ikeSession]struct{})
		}
		tcp.sessions[session] = struct{}{}
		if !tcp.bound.Swap(true) {
			s.tcpUnbound--
		}
	}
	s.halfOpen[key] = session
	if source.IsValid() {
		s.halfOpenBySource[source] = append(s.halfOpenBySource[source], session)
	}
	s.sessions[session] = struct{}{}
	s.sessionWait.Add(1)
	s.sessionAccess.Unlock()
	go s.runSession(session, message, payloads, selectedProposal, suite, path)
}

func (s *Server) runSession(session *ikeSession, message *ikeMessage, payloads serverInitPayloads, selectedProposal proposal, suite ikeCryptoSuite, path ikePath) {
	defer s.sessionWait.Done()
	defer session.responder.cancel()
	defer func() {
		for _, event := range session.inbox.close() {
			event.release()
		}
		session.closeSAs()
	}()
	err := session.handleInitialRequest(message, payloads, selectedProposal, suite, path)
	if err == nil {
		err = session.runResponderHandshake()
	}
	if session.responder.eap != nil {
		session.responder.eap.method.close()
	}
	if err != nil {
		s.detachPath(session, session.path)
		s.options.Logger.DebugContext(s.ctx, "IKEv2 handshake with ", path.peerAddress(), " failed: ", err)
		return
	}
	err = session.runEstablished()
	if !E.IsMulti(err, errPeerClosed, errRetransmissionExhausted) {
		session.sendDelete()
	}
	s.detachPath(session, session.path)
	if s.ctx.Err() == nil {
		s.options.Logger.InfoContext(s.ctx, "IKEv2 session with ", session.path.peerAddress(), " ended: ", err)
	}
}

func (s *ikeSession) handleInitialRequest(message *ikeMessage, payloads serverInitPayloads, selectedProposal proposal, suite ikeCryptoSuite, path ikePath) error {
	server := s.server
	responder := s.responder
	keyExchange, err := newIKEDHKeyExchange(suite.diffieHellman)
	if err != nil {
		return err
	}
	sharedSecret, err := keyExchange.sharedSecret(payloads.keyExchange.keyExchangeData)
	if err != nil {
		return err
	}
	responderSPI := s.allocateIKESPI()
	responderNonce := generateIKENonce()
	responsePayloads := []payloadBody{
		&securityAssociationPayload{proposals: []proposal{selectedProposal}},
		&keyExchangePayload{diffieHellmanGroup: uint16(keyExchange.group), keyExchangeData: keyExchange.encodedPublicKey},
		&noncePayload{nonce: responderNonce},
	}
	if server.clientTrust != nil {
		responsePayloads = append(responsePayloads, buildCertificateRequestPayload(server.clientTrust))
	}
	if server.certificateCredentials != nil {
		responsePayloads = append(responsePayloads, buildSignatureHashAlgorithmsNotification())
	}
	if payloads.fragmentationSupported {
		responsePayloads = append(responsePayloads, &notifyPayload{notificationType: notificationTypeIKEv2FragmentationSupported})
	}
	if payloads.intermediateSupported && s.postQuantum != PostQuantumKeyExchangeDisabled {
		responsePayloads = append(responsePayloads, &notifyPayload{notificationType: notificationTypeIntermediateExchangeSupported})
	}
	local := path.localAddress()
	if _, isTCP := path.(*tcpPath); isTCP {
		s.peerSupportsNATT = true
	} else {
		s.peerSupportsNATT, s.localBehindNAT, s.remoteBehindNAT = detectNAT(
			message.header.initiatorSPI,
			0,
			message.payloads,
			local,
			path.peerAddress(),
		)
		if !local.Addr().IsValid() || local.Addr().IsUnspecified() {
			s.localBehindNAT = false
		}
	}
	responsePayloads = append(responsePayloads, buildNATDetectionPayloads(message.header.initiatorSPI, responderSPI, local, path.peerAddress())...)
	response := &ikeMessage{
		header: ikeHeader{
			initiatorSPI: message.header.initiatorSPI,
			responderSPI: responderSPI,
			exchangeType: exchangeTypeIKESAInit,
			flags:        ikeFlagResponse,
		},
		payloads: responsePayloads,
	}
	encodedResponse := response.marshalBinary()
	keys := deriveIKEKeyMaterial(suite, payloads.nonce.nonce, responderNonce, sharedSecret, message.header.initiatorSPI, response.header.responderSPI)
	s.ike, err = newIKESA(message.header.initiatorSPI, responderSPI, false, keys, payloads.fragmentationSupported)
	if err != nil {
		return err
	}
	s.ike.nextRemoteMessageID = 1
	s.path = path
	responder.initRequest = message.raw
	responder.initResponse = encodedResponse
	responder.pendingKeyExchange = suite.additionalKeyExchange
	responder.handshake = ikeHandshake{
		initRequest:                   message.raw,
		initResponse:                  encodedResponse,
		initiatorNonce:                payloads.nonce.nonce,
		responderNonce:                responderNonce,
		peerSignatureHashes:           payloads.signatureHashes,
		peerSignatureHashNotification: payloads.signatureHashNotification,
	}
	s.writeIKE(path, [][]byte{encodedResponse})
	return nil
}

func (s *ikeSession) handleInitialRetransmission(packet []byte, path ikePath) {
	if bytes.Equal(packet, s.responder.initRequest) {
		s.writeIKE(path, [][]byte{s.responder.initResponse})
	}
}

func (s *ikeSession) runResponderHandshake() error {
	for !s.established() {
		s.timer.Reset(time.Until(s.responder.expiresAt))
		select {
		case <-s.ctx.Done():
			return s.ctx.Err()
		case <-s.timer.C:
			return E.New("IKE handshake expired")
		case <-s.inbox.ready:
			event, loaded := s.inbox.pop()
			if !loaded {
				continue
			}
			if event.kind == sessionEventPathFailed {
				failedPath := event.path
				err := event.err
				event.release()
				if samePath(failedPath, s.path) {
					return E.Cause(err, "read IKEv2 handshake path")
				}
				continue
			}
			if event.kind != sessionEventIKE {
				event.release()
				continue
			}
			err := s.handleIKEPacket(event.buffer.Bytes(), event.path)
			event.release()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *ikeSession) handleResponderHandshake(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	responder := s.responder
	switch message.header.exchangeType {
	case exchangeTypeIKEIntermediate:
		if responder.authenticationStarted || responder.pendingKeyExchange == transformIDKeyExchangeNone {
			_, err := s.sendResponse(sa, message.header, notificationPayloads(notificationTypeInvalidSyntax), path)
			return E.Errors(E.New("unexpected IKE_INTERMEDIATE request"), err)
		}
		return s.handleIntermediateRequest(sa, message, path)
	case exchangeTypeIKEAuth:
		return s.handleAuthRequest(sa, message, path)
	default:
		return s.rejectAuthentication(sa, message, path, E.New("unexpected handshake exchange type: ", uint8(message.header.exchangeType)))
	}
}

func (s *ikeSession) rejectAuthentication(sa *ikeSA, message *ikeProtectedMessage, path ikePath, cause error) error {
	responder := s.responder
	if responder.eap != nil {
		responder.eap.method.close()
		responder.eap = nil
	}
	_, err := s.sendResponse(sa, message.header, notificationPayloads(notificationTypeAuthenticationFailed), path)
	return E.Errors(cause, err)
}

func (s *ikeSession) handleIntermediateRequest(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	responder := s.responder
	method := responder.pendingKeyExchange
	peerKeyExchange, _ := common.Find(message.payloads, func(payload payloadBody) bool {
		body, loaded := payload.(*keyExchangePayload)
		return loaded && transformID(body.diffieHellmanGroup) == method
	}).(*keyExchangePayload)
	if peerKeyExchange == nil {
		_, err := s.sendResponse(sa, message.header, notificationPayloads(notificationTypeInvalidSyntax), path)
		return E.Errors(E.New("IKE_INTERMEDIATE request is missing the KE payload"), err)
	}
	keyExchange, err := newIKEKeyEncapsulationResponder(method, peerKeyExchange.keyExchangeData)
	if err != nil {
		_, responseError := s.sendResponse(sa, message.header, notificationPayloads(notificationTypeInvalidSyntax), path)
		return E.Errors(err, responseError)
	}
	response, err := s.sendResponse(sa, message.header, []payloadBody{&keyExchangePayload{
		diffieHellmanGroup: uint16(method),
		keyExchangeData:    keyExchange.keyExchangeData,
	}}, path)
	if err != nil {
		return err
	}
	responder.handshake.intermediate.accumulate(sa.keys, message, response)
	sa.keys = deriveIntermediateIKEKeyMaterial(sa.keys, keyExchange.sharedSecret, responder.handshake.initiatorNonce, responder.handshake.responderNonce, sa.initiatorSPI, sa.responderSPI)
	sa.cipher, err = newIKESKCipher(sa.keys, false)
	if err != nil {
		return err
	}
	responder.pendingKeyExchange = transformIDKeyExchangeNone
	return nil
}

func extractServerAuthPayloads(payloads []payloadBody) (serverAuthPayloads, error) {
	var result serverAuthPayloads
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *identificationPayload:
			if body.kind == payloadTypeIdentificationInitiator {
				if result.initiatorID != nil {
					return result, E.New("multiple IDi payloads in IKE_AUTH request")
				}
				result.initiatorID = body
			} else {
				if result.requestedResponder != nil {
					return result, E.New("multiple IDr payloads in IKE_AUTH request")
				}
				result.requestedResponder = body
			}
		case *authenticationPayload:
			if result.authentication != nil {
				return result, E.New("multiple AUTH payloads in IKE_AUTH request")
			}
			result.authentication = body
		case *extensibleAuthenticationPayload:
			if result.extensibleAuth != nil {
				return result, E.New("multiple EAP payloads in IKE_AUTH request")
			}
			result.extensibleAuth = body
		case *certificatePayload:
			if len(result.certificates) >= maxIKECertificateChainLength {
				return result, E.New("IKE_AUTH certificate chain exceeds limit")
			}
			result.certificates = append(result.certificates, body)
		case *configurationPayload:
			if result.configuration != nil {
				return result, E.New("multiple CP payloads in IKE_AUTH request")
			}
			result.configuration = body
		case *securityAssociationPayload:
			if result.securityAssociation != nil {
				return result, E.New("multiple SA payloads in IKE_AUTH request")
			}
			result.securityAssociation = body
		case *trafficSelectorPayload:
			if body.kind == payloadTypeTrafficSelectorInitiator {
				if result.initiatorSelectors != nil {
					return result, E.New("multiple TSi payloads in IKE_AUTH request")
				}
				result.initiatorSelectors = body
			} else {
				if result.responderSelectors != nil {
					return result, E.New("multiple TSr payloads in IKE_AUTH request")
				}
				result.responderSelectors = body
			}
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeInitialContact:
				result.initialContact = true
			case notificationTypeMOBIKESupported:
				result.mobikeSupported = true
			case notificationTypeNoNATsAllowed:
				result.noNATsAllowed = true
			case notificationTypeUseTransportMode:
				result.transportMode = true
			}
		}
	}
	return result, nil
}

func (payloads serverAuthPayloads) validateChildRequest() error {
	if payloads.initiatorID == nil {
		return E.New("IKE_AUTH is missing IDi")
	}
	if payloads.configuration == nil || payloads.securityAssociation == nil || payloads.initiatorSelectors == nil || payloads.responderSelectors == nil {
		return E.New("IKE_AUTH is missing CP, SA, TSi, or TSr")
	}
	if payloads.transportMode {
		return E.New("IKE_AUTH requested transport mode")
	}
	return nil
}

func (s *ikeSession) handleAuthRequest(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	responder := s.responder
	server := s.server
	if responder.pendingKeyExchange != transformIDKeyExchangeNone {
		_, err := s.sendResponse(sa, message.header, notificationPayloads(notificationTypeInvalidSyntax), path)
		return E.Errors(E.New("IKE_AUTH request before the negotiated IKE_INTERMEDIATE exchange"), err)
	}
	if !responder.authenticationStarted {
		responder.authenticationStarted = true
		responder.handshake.intermediateOctets = responder.handshake.intermediate.signedOctetsSuffix(message.header.messageID)
	}
	if responder.eap != nil {
		if responder.eap.masterSessionKey == nil {
			return s.handleEAPMethodRequest(sa, message, path)
		}
		return s.handleEAPFinalAuthRequest(sa, message, path)
	}
	payloads, err := extractServerAuthPayloads(message.payloads)
	if err == nil {
		err = payloads.validateChildRequest()
	}
	if err != nil {
		s.logger.DebugContext(s.ctx, "reject IKE_AUTH request: ", err)
		return s.rejectAuthentication(sa, message, path, err)
	}
	if payloads.authentication == nil && payloads.extensibleAuth == nil && (server.passwordHashes != nil || server.eapTLSConfiguration != nil) {
		err = s.beginEAPAuthentication(sa, message, payloads, path)
		if err != nil {
			s.logger.WarnContext(s.ctx, "authentication rejected for peer ", path.peerAddress(), ": ", err)
			return s.rejectAuthentication(sa, message, path, err)
		}
		return nil
	}
	if payloads.authentication == nil || payloads.extensibleAuth != nil {
		return s.rejectAuthentication(sa, message, path, E.New("invalid IKE_AUTH authentication payload combination"))
	}
	authenticationPayloads, err := s.authenticateInitialRequest(sa, payloads)
	if err != nil {
		s.logger.WarnContext(s.ctx, "authentication rejected for peer ", path.peerAddress(), ": ", err)
		return s.rejectAuthentication(sa, message, path, err)
	}
	identity := "psk:" + identificationText(payloads.initiatorID)
	if payloads.authentication.method != authenticationMethodSharedKey {
		identity = "certificate:" + identificationText(payloads.initiatorID)
	}
	return s.completeInitialChildRequest(sa, message, payloads, authenticationPayloads, identity, path)
}

func (s *ikeSession) initialIdentities(payloads serverAuthPayloads) (*identificationPayload, []byte, []byte, error) {
	err := validateIdentificationSemantics(payloads.initiatorID)
	if err != nil {
		return nil, nil, nil, err
	}
	responderID := s.server.localIdentity
	if payloads.requestedResponder != nil {
		identitiesEqual, compareError := equalIdentifications(payloads.requestedResponder, responderID)
		if compareError != nil {
			return nil, nil, nil, compareError
		}
		if !identitiesEqual {
			return nil, nil, nil, E.New("requested responder identity does not match the server identity")
		}
	}
	return responderID, payloads.initiatorID.marshalPayloadBody(), responderID.marshalPayloadBody(), nil
}

func (s *ikeSession) authenticateInitialRequest(sa *ikeSA, payloads serverAuthPayloads) ([]payloadBody, error) {
	server := s.server
	handshake := &s.responder.handshake
	responderID, initiatorIdentityBody, responderIdentityBody, err := s.initialIdentities(payloads)
	if err != nil {
		return nil, err
	}
	switch payloads.authentication.method {
	case authenticationMethodSharedKey:
		if len(server.options.PresharedKey) == 0 {
			return nil, E.New("preshared-key authentication is not configured")
		}
		if !hmac.Equal(computePSKAuthentication(sa.keys.suite.pseudorandom, server.options.PresharedKey, handshake.signedOctets(sa.keys, true, initiatorIdentityBody)), payloads.authentication.authenticationData) {
			return nil, E.New("invalid IKE PSK authentication")
		}
		return []payloadBody{
			responderID,
			&authenticationPayload{
				method:             authenticationMethodSharedKey,
				authenticationData: computePSKAuthentication(sa.keys.suite.pseudorandom, server.options.PresharedKey, handshake.signedOctets(sa.keys, false, responderIdentityBody)),
			},
		}, nil
	case authenticationMethodRSADigitalSignature,
		authenticationMethodECDSASHA256P256,
		authenticationMethodECDSASHA384P384,
		authenticationMethodECDSASHA512P521,
		authenticationMethodGenericDigitalSignature:
		if server.clientTrust == nil {
			return nil, E.New("client certificate authentication is not configured")
		}
		clientCertificate, certificateError := verifyPeerCertificate(payloads.certificates, server.clientTrust, payloads.initiatorID, "", x509.ExtKeyUsageClientAuth, server.options.Time)
		if certificateError != nil {
			return nil, certificateError
		}
		peerScheme, verifyError := verifyCertificateAuthentication(clientCertificate, handshake.signedOctets(sa.keys, true, initiatorIdentityBody), payloads.authentication, handshake.peerSignatureHashNotification)
		if verifyError != nil {
			return nil, verifyError
		}
		signatureHashes := handshake.peerSignatureHashes
		rsaPadding := rsaSignaturePaddingPKCS1
		if peerScheme != nil && peerScheme.publicKey == x509.RSA && server.certificateCredentials.Leaf.PublicKeyAlgorithm == x509.RSA {
			signatureHashes = []signatureHashAlgorithm{peerScheme.hashID}
			rsaPadding = peerScheme.rsaPadding
		}
		return s.certificateAuthenticationPayloads(sa.keys, responderID, responderIdentityBody, signatureHashes, rsaPadding)
	default:
		return nil, E.New("unsupported IKE authentication method: ", uint8(payloads.authentication.method))
	}
}

func (s *ikeSession) certificateAuthenticationPayloads(keys *ikeKeyMaterial, responderID *identificationPayload, responderIdentityBody []byte, signatureHashes []signatureHashAlgorithm, rsaPadding rsaSignaturePadding) ([]payloadBody, error) {
	server := s.server
	handshake := &s.responder.handshake
	authentication, err := signCertificateAuthentication(server.certificateCredentials, handshake.signedOctets(keys, false, responderIdentityBody),
		signatureHashes, handshake.peerSignatureHashNotification, rsaPadding)
	if err != nil {
		return nil, err
	}
	payloads := append([]payloadBody{responderID}, buildCertificatePayloads(server.certificateCredentials)...)
	return append(payloads, authentication), nil
}

func (s *ikeSession) beginEAPAuthentication(sa *ikeSA, message *ikeProtectedMessage, payloads serverAuthPayloads, path ikePath) error {
	server := s.server
	if len(payloads.certificates) != 0 {
		return E.New("initial EAP IKE_AUTH contains CERT")
	}
	responderID, _, responderIdentityBody, err := s.initialIdentities(payloads)
	if err != nil {
		return err
	}
	var method eapServerMethod
	if server.eapTLSConfiguration != nil {
		method = newEAPTLSServer(server.eapTLSConfiguration, payloads.initiatorID)
	} else {
		method = newEAPMSCHAPv2Server(server.passwordHashes)
	}
	result, err := method.start()
	if err != nil {
		method.close()
		return err
	}
	responsePayloads, err := s.certificateAuthenticationPayloads(sa.keys, responderID, responderIdentityBody, s.responder.handshake.peerSignatureHashes, rsaSignaturePaddingPKCS1)
	if err != nil {
		method.close()
		return err
	}
	_, err = s.sendResponse(sa, message.header, append(responsePayloads, &extensibleAuthenticationPayload{packet: result.packet}), path)
	if err != nil {
		method.close()
		return err
	}
	s.responder.eap = &serverEAPState{
		method:       method,
		initiatorID:  payloads.initiatorID,
		responderID:  responderID,
		childRequest: payloads,
	}
	return nil
}

func (s *ikeSession) handleEAPMethodRequest(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	state := s.responder.eap
	eapPayload, _ := common.Find(message.payloads, func(payload payloadBody) bool {
		_, loaded := payload.(*extensibleAuthenticationPayload)
		return loaded
	}).(*extensibleAuthenticationPayload)
	var result eapServerResult
	var authError error
	if eapPayload == nil {
		authError = E.New("IKE_AUTH request is missing EAP")
	} else {
		result, authError = state.method.process(eapPayload.packet)
	}
	if authError != nil {
		s.logger.WarnContext(s.ctx, "authentication rejected for peer ", path.peerAddress(), ": ", authError)
		var rejectErr error
		result, rejectErr = state.method.reject()
		if rejectErr != nil {
			return E.Errors(authError, rejectErr)
		}
	}
	rejected := result.outcome == eapServerOutcomeRejected
	switch result.outcome {
	case eapServerOutcomeAuthenticated:
		state.masterSessionKey = bytes.Clone(state.method.masterSessionKey())
		state.identity = state.method.authenticatedIdentity()
	case eapServerOutcomeRejected:
		state.method.close()
		s.responder.eap = nil
	}
	_, err := s.sendResponse(sa, message.header, []payloadBody{&extensibleAuthenticationPayload{packet: result.packet}}, path)
	if rejected {
		if authError == nil {
			authError = E.New("EAP authentication rejected")
		}
		return E.Errors(authError, err)
	}
	return err
}

func (s *ikeSession) handleEAPFinalAuthRequest(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	state := s.responder.eap
	handshake := &s.responder.handshake
	payloads, err := extractServerAuthPayloads(message.payloads)
	if err != nil || payloads.authentication == nil || payloads.authentication.method != authenticationMethodSharedKey {
		return s.rejectAuthentication(sa, message, path, E.Errors(err, E.New("invalid EAP final AUTH payload")))
	}
	initiatorIdentityBody := state.initiatorID.marshalPayloadBody()
	responderIdentityBody := state.responderID.marshalPayloadBody()
	if !hmac.Equal(computePSKAuthentication(sa.keys.suite.pseudorandom, state.masterSessionKey, handshake.signedOctets(sa.keys, true, initiatorIdentityBody)), payloads.authentication.authenticationData) {
		s.logger.WarnContext(s.ctx, "authentication rejected for peer ", path.peerAddress(), ": invalid EAP final authentication")
		return s.rejectAuthentication(sa, message, path, E.New("invalid EAP final authentication"))
	}
	authenticationPayloads := []payloadBody{&authenticationPayload{
		method:             authenticationMethodSharedKey,
		authenticationData: computePSKAuthentication(sa.keys.suite.pseudorandom, state.masterSessionKey, handshake.signedOctets(sa.keys, false, responderIdentityBody)),
	}}
	identity := "eap:" + state.identity
	state.method.close()
	s.responder.eap = nil
	return s.completeInitialChildRequest(sa, message, state.childRequest, authenticationPayloads, identity, path)
}

func (s *ikeSession) completeInitialChildRequest(sa *ikeSA, message *ikeProtectedMessage, payloads serverAuthPayloads, authenticationPayloads []payloadBody, identity string, path ikePath) error {
	server := s.server
	responder := s.responder
	failure := func(notification notificationType, cause error) error {
		_, err := s.sendResponse(sa, message.header, notificationPayloads(notification), path)
		return E.Errors(cause, err)
	}
	if payloads.noNATsAllowed && (s.localBehindNAT || s.remoteBehindNAT || (s.path != nil && path.peerAddress().Addr() != s.path.peerAddress().Addr())) {
		return failure(notificationTypeUnacceptableAddresses, E.New("peer disallowed NAT on a NATed path"))
	}
	requested, err := inspectConfigurationRequest(payloads.configuration)
	if err != nil {
		return failure(notificationTypeFailedCPRequired, err)
	}
	var probedSessions []*ikeSession
	if payloads.initialContact && identity != "" {
		probedSessions = server.probeSessionsOfIdentity(s, identity, path)
	}
	addresses, err := server.pool.acquire(requested)
	if err != nil && len(probedSessions) != 0 {
		addresses, err = server.waitDisplacedAddress(s.ctx, s.displacementTimeout(), probedSessions, requested)
	}
	if err != nil {
		return failure(notificationTypeInternalAddressFailure, err)
	}
	responder.addresses = addresses
	inboundSPI := s.allocateChildSPI()
	selectedProposal, childSuite, outboundSPI, err := selectInitialChildProposal(payloads.securityAssociation.proposals, inboundSPI)
	if err != nil {
		s.logger.WarnContext(s.ctx, "reject Child SA from ", path.peerAddress(), ": ", err)
		return failure(notificationTypeNoProposalChosen, err)
	}
	selectedInitiator, err := narrowTrafficSelectors(payloads.initiatorSelectors, common.Map(addresses, func(address netip.Prefix) trafficSelector {
		return trafficSelectorForPrefix(netip.PrefixFrom(address.Addr(), address.Addr().BitLen()))
	}), payloadTypeTrafficSelectorInitiator)
	if err != nil {
		return failure(notificationTypeTrafficSelectorsUnacceptable, err)
	}
	selectedResponder, err := narrowTrafficSelectors(payloads.responderSelectors, common.Map(server.options.Routes, trafficSelectorForPrefix), payloadTypeTrafficSelectorResponder)
	if err != nil {
		return failure(notificationTypeTrafficSelectorsUnacceptable, err)
	}
	initiatorRanges := compileTrafficSelectors(selectedInitiator.selectors)
	if !common.All(addresses, func(address netip.Prefix) bool {
		return addressRangesContain(initiatorRanges, address.Addr())
	}) {
		return failure(notificationTypeTrafficSelectorsUnacceptable, E.New("assigned addresses are outside the narrowed initiator traffic selectors"))
	}
	if len(compileTrafficSelectors(selectedResponder.selectors)) == 0 {
		return failure(notificationTypeTrafficSelectorsUnacceptable, E.New("responder traffic selectors restrict protocols or ports"))
	}
	configurationReply := buildConfigurationReply(requested, addresses, server.options.DNS, server.options.Routes, server.options.SearchDomains)
	child, err := s.newChildSA(sa.keys, childSuite, 0, slices.Concat(responder.handshake.initiatorNonce, responder.handshake.responderNonce), false,
		inboundSPI, outboundSPI, selectedResponder.selectors, selectedInitiator.selectors)
	if err != nil {
		return err
	}
	responsePayloads := authenticationPayloads
	if payloads.mobikeSupported && s.peerSupportsNATT {
		responsePayloads = append(responsePayloads, &notifyPayload{notificationType: notificationTypeMOBIKESupported})
		responsePayloads = append(responsePayloads, server.additionalAddressNotifications(path)...)
	}
	responsePayloads = append(responsePayloads,
		configurationReply,
		&securityAssociationPayload{proposals: []proposal{selectedProposal}},
		selectedInitiator,
		selectedResponder,
	)
	s.mobike = payloads.mobikeSupported && s.peerSupportsNATT
	previousPath := s.path
	s.path = path
	s.lastInbound = time.Now()
	s.scheduleIKELifetime()
	s.installChild(child)
	if !samePath(previousPath, path) {
		server.attachPath(s, path)
		server.detachPath(s, previousPath)
	} else {
		server.attachPath(s, path)
	}
	server.pool.activate(addresses, s, server.options.NewOutboundQueue(s.writeOutbound))
	server.activateSession(s, identity)
	_, err = s.sendResponse(sa, message.header, responsePayloads, path)
	if err != nil {
		return err
	}
	peerIdentity := identity
	if peerIdentity == "" {
		peerIdentity = identificationText(payloads.initiatorID)
	}
	s.logger.InfoContext(s.ctx, "peer ", path.peerAddress(), " connected as ", peerIdentity, ", assigned ", strings.Join(common.Map(addresses, netip.Prefix.String), " "))
	return nil
}

func (s *Server) activateSession(session *ikeSession, identity string) {
	s.sessionAccess.Lock()
	s.removeHalfOpenLocked(session)
	session.responder.identity = identity
	s.sessionAccess.Unlock()
}

func (s *Server) probeSessionsOfIdentity(session *ikeSession, identity string, path ikePath) []*ikeSession {
	var probed []*ikeSession
	s.sessionAccess.RLock()
	for other := range s.sessions {
		if other == session || other.responder.identity != identity {
			continue
		}
		snapshot := other.snapshot.Load()
		if snapshot != nil && samePath(snapshot.path, path) {
			other.displacementPending.Store(true)
			other.responder.cancel()
			probed = append(probed, other)
			continue
		}
		other.displacementPending.Store(true)
		other.displacementRequested.Store(true)
		other.signal()
		probed = append(probed, other)
	}
	s.sessionAccess.RUnlock()
	return probed
}

func (s *Server) waitDisplacedAddress(ctx context.Context, timeout time.Duration, probed []*ikeSession, requested requestedConfiguration) ([]netip.Prefix, error) {
	timer := time.NewTimer(timeout + 100*time.Millisecond)
	defer timer.Stop()
	for {
		s.sessionAccess.RLock()
		changed := s.displacementChanged
		anyPending := slices.ContainsFunc(probed, func(candidate *ikeSession) bool {
			return candidate.displacementPending.Load()
		})
		s.sessionAccess.RUnlock()
		addresses, err := s.pool.acquire(requested)
		if err == nil || !anyPending {
			return addresses, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			return s.pool.acquire(requested)
		case <-changed:
		}
	}
}

func (s *ikeSession) writeOutbound(buffers []*buf.Buffer) {
	s.outboundAccess.Lock()
	defer s.outboundAccess.Unlock()
	sealed, path, err := s.sealOutbound(buffers)
	if err != nil || len(sealed) == 0 {
		return
	}
	err = path.writeESP(sealed)
	if err != nil {
		s.logger.DebugContext(s.ctx, "write ESP packets: ", err)
	}
}
