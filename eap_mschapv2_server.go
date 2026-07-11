package ikev2

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

const eapMSCHAPv2ServerName = "sing-ikev2"

type eapMSCHAPv2ServerState uint8

const (
	eapMSCHAPv2ServerStateExpectIdentity eapMSCHAPv2ServerState = iota
	eapMSCHAPv2ServerStateExpectResponse
	eapMSCHAPv2ServerStateExpectSuccess
	eapMSCHAPv2ServerStateCredentialsRejected
	eapMSCHAPv2ServerStateExpectFailure
	eapMSCHAPv2ServerStateComplete
	eapMSCHAPv2ServerStateRejected
)

type eapMSCHAPv2Server struct {
	passwordHashes         map[string][16]byte
	state                  eapMSCHAPv2ServerState
	identifier             uint8
	mschapv2Identifier     uint8
	username               string
	authenticatorChallenge [eapMSCHAPv2ChallengeLength]byte
	pendingMSK             [64]byte
}

func newEAPMSCHAPv2Server(passwordHashes map[string][16]byte) *eapMSCHAPv2Server {
	return &eapMSCHAPv2Server{
		passwordHashes: passwordHashes,
		identifier:     randomNonzeroEAPIdentifier(),
	}
}

func (s *eapMSCHAPv2Server) start() (eapServerResult, error) {
	packetData := (&eapPacket{
		code:       eapCodeRequest,
		identifier: s.identifier,
		packetType: eapTypeIdentity,
	}).marshalBinary()
	return eapServerResult{packet: packetData, outcome: eapServerOutcomeContinue}, nil
}

func (s *eapMSCHAPv2Server) process(responseData []byte) (eapServerResult, error) {
	if s.state == eapMSCHAPv2ServerStateComplete || s.state == eapMSCHAPv2ServerStateRejected {
		return eapServerResult{}, E.New("EAP-MSCHAPv2 server exchange is finished")
	}
	response, err := parseEAPPacket(responseData)
	if err != nil {
		return eapServerResult{}, err
	}
	if response.code != eapCodeResponse {
		return eapServerResult{}, E.New("EAP-MSCHAPv2 server received a non-response EAP packet")
	}
	if response.identifier != s.identifier {
		return eapServerResult{}, E.New("unexpected EAP response identifier: ", response.identifier)
	}
	switch s.state {
	case eapMSCHAPv2ServerStateExpectIdentity:
		return s.processIdentityResponse(response)
	case eapMSCHAPv2ServerStateExpectResponse:
		return s.processChallengeResponse(responseData, response)
	case eapMSCHAPv2ServerStateExpectFailure:
		return s.reject()
	default:
		return s.processSuccessResponse(responseData, response)
	}
}

func (s *eapMSCHAPv2Server) processIdentityResponse(response *eapPacket) (eapServerResult, error) {
	if response.packetType != eapTypeIdentity {
		return eapServerResult{}, E.New("expected EAP identity response, got type ", uint8(response.packetType))
	}
	if len(response.typeData) > eapMaximumIdentityLength {
		return eapServerResult{}, E.New("EAP identity response exceeds limit")
	}
	nextIdentifier := s.identifier + 1
	rand.Read(s.authenticatorChallenge[:])
	packetData := (&eapMSCHAPv2Packet{
		code:               eapCodeRequest,
		identifier:         nextIdentifier,
		mschapv2Identifier: nextIdentifier,
		body: &eapMSCHAPv2Challenge{
			challenge: s.authenticatorChallenge,
			name:      []byte(eapMSCHAPv2ServerName),
		},
	}).marshalBinary()
	s.identifier = nextIdentifier
	s.mschapv2Identifier = nextIdentifier
	s.state = eapMSCHAPv2ServerStateExpectResponse
	return eapServerResult{packet: packetData, outcome: eapServerOutcomeContinue}, nil
}

func (s *eapMSCHAPv2Server) processChallengeResponse(responseData []byte, response *eapPacket) (eapServerResult, error) {
	if response.packetType != eapTypeMSCHAPv2 {
		return eapServerResult{}, E.New("expected EAP-MSCHAPv2 response, got type ", uint8(response.packetType))
	}
	mschapv2Packet, err := parseEAPMSCHAPv2Packet(responseData)
	if err != nil {
		return eapServerResult{}, err
	}
	acknowledgement, acknowledgementLoaded := mschapv2Packet.body.(*eapMSCHAPv2Acknowledgement)
	if acknowledgementLoaded && acknowledgement.result == eapMSCHAPv2OpcodeFailure {
		return s.reject()
	}
	if mschapv2Packet.mschapv2Identifier != s.mschapv2Identifier {
		return eapServerResult{}, E.New("unexpected MSCHAPv2 response identifier: ", mschapv2Packet.mschapv2Identifier)
	}
	responseBody, loaded := mschapv2Packet.body.(*eapMSCHAPv2Response)
	if !loaded {
		return eapServerResult{}, E.New("expected EAP-MSCHAPv2 challenge response")
	}
	if len(responseBody.name) == 0 || len(responseBody.name) > eapMaximumIdentityLength {
		return eapServerResult{}, E.New("invalid EAP-MSCHAPv2 response name length")
	}
	challengeUsername := responseBody.name
	domainSeparator := bytes.IndexByte(challengeUsername, '\\')
	if domainSeparator >= 0 {
		challengeUsername = challengeUsername[domainSeparator+1:]
	}
	passwordHash, found := s.passwordHashes[string(responseBody.name)]
	if !found {
		rand.Read(passwordHash[:])
	}
	keyMaterial := deriveEAPMSCHAPv2KeyMaterial(s.authenticatorChallenge, responseBody.peerChallenge, challengeUsername, passwordHash)
	if !found || subtle.ConstantTimeCompare(keyMaterial.ntResponse[:], responseBody.ntResponse[:]) != 1 {
		s.state = eapMSCHAPv2ServerStateCredentialsRejected
		return eapServerResult{}, E.New("invalid EAP-MSCHAPv2 credentials for user ", strconv.Quote(string(responseBody.name)))
	}
	nextIdentifier := s.identifier + 1
	packetData := (&eapMSCHAPv2Packet{
		code:               eapCodeRequest,
		identifier:         nextIdentifier,
		mschapv2Identifier: s.mschapv2Identifier,
		body: &eapMSCHAPv2SuccessRequest{
			authenticatorResponse: keyMaterial.authenticatorResponse,
			message:               []byte("Welcome"),
		},
	}).marshalBinary()
	s.identifier = nextIdentifier
	s.username = string(responseBody.name)
	s.pendingMSK = keyMaterial.msk
	s.state = eapMSCHAPv2ServerStateExpectSuccess
	return eapServerResult{packet: packetData, outcome: eapServerOutcomeContinue}, nil
}

func (s *eapMSCHAPv2Server) processSuccessResponse(responseData []byte, response *eapPacket) (eapServerResult, error) {
	if response.packetType != eapTypeMSCHAPv2 {
		return eapServerResult{}, E.New("expected EAP-MSCHAPv2 success response, got type ", uint8(response.packetType))
	}
	mschapv2Packet, err := parseEAPMSCHAPv2Packet(responseData)
	if err != nil {
		return eapServerResult{}, err
	}
	acknowledgement, loaded := mschapv2Packet.body.(*eapMSCHAPv2Acknowledgement)
	if !loaded {
		return eapServerResult{}, E.New("expected EAP-MSCHAPv2 success acknowledgement")
	}
	if acknowledgement.result == eapMSCHAPv2OpcodeFailure {
		return s.reject()
	}
	packetData := (&eapPacket{code: eapCodeSuccess, identifier: s.identifier}).marshalBinary()
	s.state = eapMSCHAPv2ServerStateComplete
	return eapServerResult{packet: packetData, outcome: eapServerOutcomeAuthenticated}, nil
}

func (s *eapMSCHAPv2Server) reject() (eapServerResult, error) {
	if s.state == eapMSCHAPv2ServerStateCredentialsRejected {
		nextIdentifier := s.identifier + 1
		packetData := (&eapMSCHAPv2Packet{
			code:               eapCodeRequest,
			identifier:         nextIdentifier,
			mschapv2Identifier: s.mschapv2Identifier,
			body: &eapMSCHAPv2FailureRequest{
				message: []byte("E=691 R=0 C=" + strings.ToUpper(hex.EncodeToString(s.authenticatorChallenge[:])) + " V=3 M=Authentication failed"),
			},
		}).marshalBinary()
		s.identifier = nextIdentifier
		s.state = eapMSCHAPv2ServerStateExpectFailure
		return eapServerResult{packet: packetData, outcome: eapServerOutcomeContinue}, nil
	}
	packetData := (&eapPacket{code: eapCodeFailure, identifier: s.identifier}).marshalBinary()
	s.state = eapMSCHAPv2ServerStateRejected
	return eapServerResult{packet: packetData, outcome: eapServerOutcomeRejected}, nil
}

func (s *eapMSCHAPv2Server) masterSessionKey() []byte {
	return s.pendingMSK[:]
}

func (s *eapMSCHAPv2Server) authenticatedIdentity() string {
	return "eap-mschapv2:" + s.username
}

func (s *eapMSCHAPv2Server) close() {}

func randomNonzeroEAPIdentifier() uint8 {
	var identifier [1]byte
	for identifier[0] == 0 {
		rand.Read(identifier[:])
	}
	return identifier[0]
}
