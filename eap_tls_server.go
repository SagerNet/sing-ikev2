package ikev2

import (
	"crypto/tls"
	"crypto/x509"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type eapTLSServerState uint8

const (
	eapTLSServerStateExpectHandshake eapTLSServerState = iota
	eapTLSServerStateExpectFinalResponse
	eapTLSServerStateComplete
	eapTLSServerStateRejected
)

type eapTLSServer struct {
	configuration *tls.Config
	state         eapTLSServerState
	identifier    uint8
	session       *eapTLSSession
	sender        eapTLSFragmentSender
	receiver      eapTLSFragmentReceiver
	messageCount  int
	key           [eapTLSMasterSessionKeySize]byte
	peerIdentity  string
}

func newEAPTLSServer(certificate *tls.Certificate, clientTrust *certificateTrust, timeFunc func() time.Time) (*eapTLSServer, error) {
	if !certificatePermitsExtKeyUsage(certificate.Leaf, x509.ExtKeyUsageServerAuth) {
		return nil, E.New("EAP-TLS server certificate extended key usage does not permit TLS server authentication")
	}
	return &eapTLSServer{configuration: &tls.Config{
		Certificates:           []tls.Certificate{*certificate},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              clientTrust.roots,
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		Time:                   timeFunc,
	}}, nil
}

func (s *eapTLSServer) start(identifier uint8) (eapServerResult, error) {
	s.session = newEAPTLSSession(s.configuration, false)
	status, outbound, err := s.session.wait()
	if err != nil {
		return eapServerResult{}, E.Cause(err, "start EAP-TLS handshake")
	}
	if status != eapTLSStatusNeedInput || len(outbound) != 0 {
		return eapServerResult{}, E.New("EAP-TLS server did not await a client hello")
	}
	s.identifier = identifier
	request := &eapTLSPacket{
		code:       eapCodeRequest,
		identifier: identifier,
		flags:      eapTLSFlagStart,
	}
	return eapServerResult{packet: request.toEAPPacket(), outcome: eapServerOutcomeContinue}, nil
}

func (s *eapTLSServer) process(response *eapPacket) (eapServerResult, error) {
	if s.state == eapTLSServerStateComplete || s.state == eapTLSServerStateRejected {
		return eapServerResult{}, E.New("EAP-TLS server exchange is finished")
	}
	if response.identifier != s.identifier {
		return eapServerResult{}, E.New("unexpected EAP response identifier: ", response.identifier)
	}
	s.messageCount++
	if s.messageCount > eapTLSMaximumMessageCount {
		return eapServerResult{}, E.New("EAP-TLS exchange exceeds ", eapTLSMaximumMessageCount, " messages")
	}
	switch s.state {
	case eapTLSServerStateExpectHandshake:
		return s.processHandshakeResponse(response)
	default:
		return s.processFinalResponse(response)
	}
}

func (s *eapTLSServer) processHandshakeResponse(response *eapPacket) (eapServerResult, error) {
	packet, err := parseEAPTLSPacket(response)
	if err != nil {
		return eapServerResult{}, err
	}
	if s.sender.hasPending() {
		if !packet.isAcknowledgement() {
			return eapServerResult{}, E.New("expected EAP-TLS fragment acknowledgement")
		}
		return s.sendFragment()
	}
	complete, err := s.receiver.accept(packet)
	if err != nil {
		return eapServerResult{}, err
	}
	if !complete {
		return s.sendAcknowledgement()
	}
	message := s.receiver.take()
	if len(message) == 0 {
		return eapServerResult{}, E.New("empty EAP-TLS handshake message")
	}
	status, outbound, err := s.session.advance(message)
	if err != nil {
		return eapServerResult{}, E.Cause(err, "process EAP-TLS handshake message")
	}
	if status == eapTLSStatusNeedInput {
		if len(outbound) == 0 {
			return s.sendAcknowledgement()
		}
		s.sender.reset(outbound)
		return s.sendFragment()
	}
	err = s.completeHandshake()
	if err != nil {
		return eapServerResult{}, err
	}
	if len(outbound) == 0 {
		return s.succeed()
	}
	s.sender.reset(outbound)
	s.state = eapTLSServerStateExpectFinalResponse
	return s.sendFragment()
}

func (s *eapTLSServer) processFinalResponse(response *eapPacket) (eapServerResult, error) {
	packet, err := parseEAPTLSPacket(response)
	if err != nil {
		return eapServerResult{}, err
	}
	if s.sender.hasPending() {
		if !packet.isAcknowledgement() {
			return eapServerResult{}, E.New("expected EAP-TLS fragment acknowledgement")
		}
		return s.sendFragment()
	}
	return s.succeed()
}

func (s *eapTLSServer) completeHandshake() error {
	state := s.session.conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return E.New("EAP-TLS peer did not present a certificate")
	}
	peerIdentity, err := buildCertificateLocalIdentity(state.PeerCertificates[0], "", nil, payloadTypeIdentificationInitiator)
	if err != nil {
		return E.Cause(err, "derive EAP-TLS peer identity")
	}
	s.peerIdentity = identificationText(peerIdentity)
	copy(s.key[:], s.session.masterSessionKey())
	return nil
}

func (s *eapTLSServer) sendFragment() (eapServerResult, error) {
	return eapServerResult{packet: s.sender.next(eapCodeRequest, s.nextIdentifier()), outcome: eapServerOutcomeContinue}, nil
}

func (s *eapTLSServer) sendAcknowledgement() (eapServerResult, error) {
	request := &eapTLSPacket{code: eapCodeRequest, identifier: s.nextIdentifier()}
	return eapServerResult{packet: request.toEAPPacket(), outcome: eapServerOutcomeContinue}, nil
}

func (s *eapTLSServer) succeed() (eapServerResult, error) {
	s.session.pipe.Close()
	s.session = nil
	s.state = eapTLSServerStateComplete
	return eapServerResult{
		packet:  &eapPacket{code: eapCodeSuccess, identifier: s.identifier},
		outcome: eapServerOutcomeAuthenticated,
	}, nil
}

func (s *eapTLSServer) reject() (eapServerResult, error) {
	if s.session != nil {
		s.session.pipe.Close()
	}
	s.state = eapTLSServerStateRejected
	return eapServerResult{
		packet:  &eapPacket{code: eapCodeFailure, identifier: s.identifier},
		outcome: eapServerOutcomeRejected,
	}, nil
}

func (s *eapTLSServer) nextIdentifier() uint8 {
	s.identifier++
	return s.identifier
}

func (s *eapTLSServer) masterSessionKey() []byte {
	return s.key[:]
}

func (s *eapTLSServer) authenticatedIdentity() (identity, username string) {
	return "eap-tls:" + s.peerIdentity, ""
}

func (s *eapTLSServer) Close() error {
	if s.session != nil {
		return s.session.pipe.Close()
	}
	return nil
}
