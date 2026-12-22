package ikev2

import (
	"crypto/tls"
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
	key           [eapTLSMasterSessionKeySize]byte
	peerIdentity  string
}

func newEAPTLSServer(certificate *tls.Certificate, clientTrust *certificateTrust, timeFunc func() time.Time) *eapTLSServer {
	return &eapTLSServer{configuration: &tls.Config{
		Certificates: []tls.Certificate{*certificate},
		ClientAuth:   tls.RequireAnyClientCert,
		ClientCAs:    clientTrust.roots,
		VerifyConnection: func(state tls.ConnectionState) error {
			err := verifyCertificateChain(state.PeerCertificates, clientTrust, "", timeFunc)
			if err != nil {
				return E.Cause(err, "verify EAP-TLS client certificate chain")
			}
			return nil
		},
		MinVersion:             tls.VersionTLS12,
		SessionTicketsDisabled: true,
		Time:                   timeFunc,
	}}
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
		if len(packet.data) != 0 {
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
	s.peerIdentity = certificatePeerIdentity(s.session.conn.ConnectionState().PeerCertificates[0], nil)
	copy(s.key[:], s.session.masterSessionKey())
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
		if len(packet.data) != 0 {
			return eapServerResult{}, E.New("expected EAP-TLS fragment acknowledgement")
		}
		return s.sendFragment()
	}
	return s.succeed()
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
