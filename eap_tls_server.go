package ikev2

import (
	"crypto/tls"

	E "github.com/sagernet/sing/common/exceptions"
)

type eapTLSServerState uint8

const (
	eapTLSServerStateExpectIdentity eapTLSServerState = iota
	eapTLSServerStateExpectHandshake
	eapTLSServerStateExpectFinalResponse
	eapTLSServerStateComplete
	eapTLSServerStateRejected
)

type eapTLSServer struct {
	configuration *tls.Config
	peerIdentity  *identificationPayload
	state         eapTLSServerState
	identifier    uint8
	session       *eapTLSSession
	sender        eapTLSFragmentSender
	receiver      eapTLSFragmentReceiver
	messageCount  int
	key           [eapTLSMasterSessionKeySize]byte
}

func newEAPTLSServer(configuration *tls.Config, peerIdentity *identificationPayload) *eapTLSServer {
	return &eapTLSServer{
		configuration: configuration,
		peerIdentity:  peerIdentity,
		identifier:    randomNonzeroEAPIdentifier(),
	}
}

func (s *eapTLSServer) start() (eapServerResult, error) {
	request := &eapPacket{
		code:       eapCodeRequest,
		identifier: s.identifier,
		packetType: eapTypeIdentity,
	}
	return eapServerResult{packet: request.marshalBinary(), outcome: eapServerOutcomeContinue}, nil
}

func (s *eapTLSServer) process(responseData []byte) (eapServerResult, error) {
	if s.state == eapTLSServerStateComplete || s.state == eapTLSServerStateRejected {
		return eapServerResult{}, E.New("EAP-TLS server exchange is finished")
	}
	response, err := parseEAPPacket(responseData)
	if err != nil {
		return eapServerResult{}, err
	}
	if response.code != eapCodeResponse {
		return eapServerResult{}, E.New("EAP-TLS server received a non-response EAP packet")
	}
	if response.identifier != s.identifier {
		return eapServerResult{}, E.New("unexpected EAP response identifier: ", response.identifier)
	}
	s.messageCount++
	if s.messageCount > eapTLSMaximumMessageCount {
		return eapServerResult{}, E.New("EAP-TLS exchange exceeds ", eapTLSMaximumMessageCount, " messages")
	}
	switch s.state {
	case eapTLSServerStateExpectIdentity:
		return s.processIdentityResponse(response)
	case eapTLSServerStateExpectHandshake:
		return s.processHandshakeResponse(response)
	case eapTLSServerStateExpectFinalResponse:
		return s.processFinalResponse(response)
	default:
		return eapServerResult{}, E.New("invalid EAP-TLS server state: ", uint8(s.state))
	}
}

func (s *eapTLSServer) processIdentityResponse(response *eapPacket) (eapServerResult, error) {
	if response.packetType != eapTypeIdentity {
		return eapServerResult{}, E.New("expected EAP identity response, got type ", uint8(response.packetType))
	}
	if len(response.typeData) > eapMaximumIdentityLength {
		return eapServerResult{}, E.New("EAP identity response exceeds limit")
	}
	s.session = newEAPTLSSession(s.configuration, false)
	status, outbound, err := s.session.wait()
	if err != nil {
		return eapServerResult{}, E.Cause(err, "start EAP-TLS handshake")
	}
	if status != eapTLSStatusNeedInput || len(outbound) != 0 {
		return eapServerResult{}, E.New("EAP-TLS server did not await a client hello")
	}
	request := &eapTLSPacket{
		code:       eapCodeRequest,
		identifier: s.nextIdentifier(),
		flags:      eapTLSFlagStart,
	}
	s.state = eapTLSServerStateExpectHandshake
	return eapServerResult{packet: request.marshalBinary(), outcome: eapServerOutcomeContinue}, nil
}

func (s *eapTLSServer) processHandshakeResponse(response *eapPacket) (eapServerResult, error) {
	if response.packetType == eapTypeNak {
		return eapServerResult{}, E.New("EAP peer refused EAP-TLS")
	}
	if response.packetType != eapTypeTLS {
		return eapServerResult{}, E.New("expected EAP-TLS response, got type ", uint8(response.packetType))
	}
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
	if response.packetType != eapTypeTLS {
		return eapServerResult{}, E.New("expected EAP-TLS response, got type ", uint8(response.packetType))
	}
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
	key, err := s.session.masterSessionKey()
	if err != nil {
		return err
	}
	state := s.session.conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return E.New("EAP-TLS peer did not present a certificate")
	}
	err = verifyCertificateIdentity(state.PeerCertificates[0], s.peerIdentity)
	if err != nil {
		return E.Cause(err, "verify EAP-TLS peer certificate identity")
	}
	copy(s.key[:], key)
	return nil
}

func (s *eapTLSServer) sendFragment() (eapServerResult, error) {
	packetData, err := s.sender.next(eapCodeRequest, s.nextIdentifier())
	if err != nil {
		return eapServerResult{}, err
	}
	return eapServerResult{packet: packetData, outcome: eapServerOutcomeContinue}, nil
}

func (s *eapTLSServer) sendAcknowledgement() (eapServerResult, error) {
	request := &eapTLSPacket{code: eapCodeRequest, identifier: s.nextIdentifier()}
	return eapServerResult{packet: request.marshalBinary(), outcome: eapServerOutcomeContinue}, nil
}

func (s *eapTLSServer) succeed() (eapServerResult, error) {
	success := &eapPacket{code: eapCodeSuccess, identifier: s.identifier}
	s.session.pipe.Close()
	s.session = nil
	s.state = eapTLSServerStateComplete
	return eapServerResult{packet: success.marshalBinary(), outcome: eapServerOutcomeAuthenticated}, nil
}

func (s *eapTLSServer) reject() (eapServerResult, error) {
	failure := &eapPacket{code: eapCodeFailure, identifier: s.identifier}
	if s.session != nil {
		s.session.pipe.Close()
	}
	s.state = eapTLSServerStateRejected
	return eapServerResult{packet: failure.marshalBinary(), outcome: eapServerOutcomeRejected}, nil
}

func (s *eapTLSServer) nextIdentifier() uint8 {
	s.identifier++
	return s.identifier
}

func (s *eapTLSServer) masterSessionKey() []byte {
	return s.key[:]
}

func (s *eapTLSServer) authenticatedIdentity() string {
	return "certificate:" + identificationText(s.peerIdentity)
}

func (s *eapTLSServer) close() {
	if s.session != nil {
		s.session.pipe.Close()
	}
}
