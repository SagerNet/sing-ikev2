package ikev2

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"

	E "github.com/sagernet/sing/common/exceptions"
)

type eapMSCHAPv2ClientState uint8

const (
	eapMSCHAPv2ClientStateExpectIdentity eapMSCHAPv2ClientState = iota
	eapMSCHAPv2ClientStateExpectChallenge
	eapMSCHAPv2ClientStateExpectSuccessRequest
	eapMSCHAPv2ClientStateExpectResult
	eapMSCHAPv2ClientStateComplete
	eapMSCHAPv2ClientStateRejected
)

type eapMSCHAPv2Client struct {
	username              []byte
	passwordHash          [16]byte
	state                 eapMSCHAPv2ClientState
	identifier            uint8
	authenticatorResponse [eapMSCHAPv2AuthenticatorLength]byte
	msk                   [64]byte
}

func (c *eapMSCHAPv2Client) process(requestData []byte) ([]byte, bool, error) {
	if c.state == eapMSCHAPv2ClientStateComplete || c.state == eapMSCHAPv2ClientStateRejected {
		return nil, false, E.New("EAP-MSCHAPv2 client exchange is finished")
	}
	request, err := parseEAPPacket(requestData)
	if err != nil {
		return nil, false, err
	}
	if request.code == eapCodeFailure {
		c.state = eapMSCHAPv2ClientStateRejected
		return nil, false, ErrClientAuthenticationFailed
	}
	if c.state == eapMSCHAPv2ClientStateExpectResult {
		if request.code != eapCodeSuccess || request.identifier != c.identifier {
			return nil, false, E.New("expected matching EAP success result")
		}
		c.state = eapMSCHAPv2ClientStateComplete
		return nil, true, nil
	}
	if request.code != eapCodeRequest {
		return nil, false, E.New("EAP-MSCHAPv2 client received a non-request EAP packet")
	}
	switch c.state {
	case eapMSCHAPv2ClientStateExpectIdentity:
		if request.packetType != eapTypeIdentity {
			return c.processChallengeRequest(requestData, request)
		}
		c.state = eapMSCHAPv2ClientStateExpectChallenge
		return (&eapPacket{
			code:       eapCodeResponse,
			identifier: request.identifier,
			packetType: eapTypeIdentity,
			typeData:   c.username,
		}).marshalBinary(), false, nil
	case eapMSCHAPv2ClientStateExpectChallenge:
		return c.processChallengeRequest(requestData, request)
	default:
		return c.processSuccessRequest(requestData, request)
	}
}

func (c *eapMSCHAPv2Client) processChallengeRequest(requestData []byte, request *eapPacket) ([]byte, bool, error) {
	if request.packetType != eapTypeMSCHAPv2 {
		return (&eapPacket{
			code:       eapCodeResponse,
			identifier: request.identifier,
			packetType: eapTypeNak,
			typeData:   []byte{byte(eapTypeMSCHAPv2)},
		}).marshalBinary(), false, nil
	}
	requestPacket, err := parseEAPMSCHAPv2Packet(requestData)
	if err != nil {
		return nil, false, err
	}
	challenge, loaded := requestPacket.body.(*eapMSCHAPv2Challenge)
	if !loaded {
		if _, failure := requestPacket.body.(*eapMSCHAPv2FailureRequest); failure {
			c.state = eapMSCHAPv2ClientStateRejected
			return nil, false, ErrClientAuthenticationFailed
		}
		return nil, false, E.New("expected EAP-MSCHAPv2 challenge")
	}
	var peerChallenge [eapMSCHAPv2ChallengeLength]byte
	rand.Read(peerChallenge[:])
	challengeUsername := c.username
	domainSeparator := bytes.IndexByte(challengeUsername, '\\')
	if domainSeparator >= 0 {
		challengeUsername = challengeUsername[domainSeparator+1:]
	}
	keyMaterial := deriveEAPMSCHAPv2KeyMaterial(challenge.challenge, peerChallenge, challengeUsername, c.passwordHash)
	responseData := (&eapMSCHAPv2Packet{
		code:               eapCodeResponse,
		identifier:         request.identifier,
		mschapv2Identifier: requestPacket.mschapv2Identifier,
		body: &eapMSCHAPv2Response{
			peerChallenge: peerChallenge,
			ntResponse:    keyMaterial.ntResponse,
			name:          c.username,
		},
	}).marshalBinary()
	c.authenticatorResponse = keyMaterial.authenticatorResponse
	c.msk = keyMaterial.msk
	c.state = eapMSCHAPv2ClientStateExpectSuccessRequest
	return responseData, false, nil
}

func (c *eapMSCHAPv2Client) processSuccessRequest(requestData []byte, request *eapPacket) ([]byte, bool, error) {
	if request.packetType != eapTypeMSCHAPv2 {
		return nil, false, E.New("expected EAP-MSCHAPv2 success request, got type ", uint8(request.packetType))
	}
	requestPacket, err := parseEAPMSCHAPv2Packet(requestData)
	if err != nil {
		return nil, false, err
	}
	success, loaded := requestPacket.body.(*eapMSCHAPv2SuccessRequest)
	if !loaded {
		if _, failure := requestPacket.body.(*eapMSCHAPv2FailureRequest); failure {
			c.state = eapMSCHAPv2ClientStateRejected
			return nil, false, ErrClientAuthenticationFailed
		}
		return nil, false, E.New("expected EAP-MSCHAPv2 success request")
	}
	if subtle.ConstantTimeCompare(c.authenticatorResponse[:], success.authenticatorResponse[:]) != 1 {
		c.state = eapMSCHAPv2ClientStateRejected
		return nil, false, ErrClientAuthenticationFailed
	}
	responseData := (&eapMSCHAPv2Packet{
		code:       eapCodeResponse,
		identifier: request.identifier,
		body:       &eapMSCHAPv2Acknowledgement{result: eapMSCHAPv2OpcodeSuccess},
	}).marshalBinary()
	c.identifier = request.identifier
	c.state = eapMSCHAPv2ClientStateExpectResult
	return responseData, false, nil
}

func (c *eapMSCHAPv2Client) masterSessionKey() []byte {
	return c.msk[:]
}

func (c *eapMSCHAPv2Client) close() {}
