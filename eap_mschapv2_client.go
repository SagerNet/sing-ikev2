package ikev2

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"unicode/utf8"

	E "github.com/sagernet/sing/common/exceptions"
)

type eapMSCHAPv2ClientState uint8

const (
	eapMSCHAPv2ClientStateExpectChallenge eapMSCHAPv2ClientState = iota
	eapMSCHAPv2ClientStateExpectSuccessRequest
	eapMSCHAPv2ClientStateExpectResult
	eapMSCHAPv2ClientStateComplete
	eapMSCHAPv2ClientStateRejected
)

type eapMSCHAPv2ClientCredentials struct {
	username     []byte
	passwordHash [16]byte
}

func loadEAPMSCHAPv2ClientCredentials(username string, password string) (*eapMSCHAPv2ClientCredentials, error) {
	if username == "" || password == "" {
		return nil, E.New("EAP-MSCHAPv2 username and password are required")
	}
	if !utf8.ValidString(username) {
		return nil, E.New("EAP-MSCHAPv2 username is not valid UTF-8")
	}
	if len(username) > eapMaximumIdentityLength {
		return nil, E.New("EAP-MSCHAPv2 username exceeds 256 bytes")
	}
	passwordHash, err := eapMSCHAPv2NTPasswordHash(password)
	if err != nil {
		return nil, E.Cause(err, "hash EAP-MSCHAPv2 password")
	}
	return &eapMSCHAPv2ClientCredentials{username: []byte(username), passwordHash: passwordHash}, nil
}

func (c *eapMSCHAPv2ClientCredentials) newClient() *eapClient {
	return &eapClient{
		identity:   c.username,
		methodType: eapTypeMSCHAPv2,
		method:     &eapMSCHAPv2Client{username: c.username, passwordHash: c.passwordHash},
	}
}

type eapMSCHAPv2Client struct {
	username              []byte
	passwordHash          [16]byte
	state                 eapMSCHAPv2ClientState
	identifier            uint8
	authenticatorResponse [eapMSCHAPv2AuthenticatorLength]byte
	msk                   [64]byte
}

func (c *eapMSCHAPv2Client) process(request *eapPacket) (*eapPacket, bool, error) {
	if c.state == eapMSCHAPv2ClientStateComplete || c.state == eapMSCHAPv2ClientStateRejected {
		return nil, false, E.New("EAP-MSCHAPv2 client exchange is finished")
	}
	if request.code == eapCodeSuccess {
		if c.state != eapMSCHAPv2ClientStateExpectResult || request.identifier != c.identifier {
			return nil, false, E.New("unexpected EAP success")
		}
		c.state = eapMSCHAPv2ClientStateComplete
		return nil, true, nil
	}
	switch c.state {
	case eapMSCHAPv2ClientStateExpectChallenge:
		return c.processChallengeRequest(request)
	case eapMSCHAPv2ClientStateExpectSuccessRequest:
		return c.processSuccessRequest(request)
	default:
		return nil, false, E.New("unexpected EAP-MSCHAPv2 request while awaiting the EAP result")
	}
}

func (c *eapMSCHAPv2Client) processChallengeRequest(request *eapPacket) (*eapPacket, bool, error) {
	requestPacket, err := parseEAPMSCHAPv2Packet(request)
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
	response := (&eapMSCHAPv2Packet{
		code:               eapCodeResponse,
		identifier:         request.identifier,
		mschapv2Identifier: requestPacket.mschapv2Identifier,
		body: &eapMSCHAPv2Response{
			peerChallenge: peerChallenge,
			ntResponse:    keyMaterial.ntResponse,
			name:          c.username,
		},
	}).toEAPPacket()
	c.authenticatorResponse = keyMaterial.authenticatorResponse
	c.msk = keyMaterial.msk
	c.state = eapMSCHAPv2ClientStateExpectSuccessRequest
	return response, false, nil
}

func (c *eapMSCHAPv2Client) processSuccessRequest(request *eapPacket) (*eapPacket, bool, error) {
	requestPacket, err := parseEAPMSCHAPv2Packet(request)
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
	response := (&eapMSCHAPv2Packet{
		code:       eapCodeResponse,
		identifier: request.identifier,
		body:       &eapMSCHAPv2Acknowledgement{result: eapMSCHAPv2OpcodeSuccess},
	}).toEAPPacket()
	c.identifier = request.identifier
	c.state = eapMSCHAPv2ClientStateExpectResult
	return response, false, nil
}

func (c *eapMSCHAPv2Client) masterSessionKey() []byte {
	return c.msk[:]
}
