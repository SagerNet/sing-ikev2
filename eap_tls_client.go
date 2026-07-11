package ikev2

import (
	"crypto/tls"
	"crypto/x509"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

func verifyEAPTLSServerCertificate(certificates []*x509.Certificate, roots *x509.CertPool, serverIdentity *identificationPayload, serverName string, timeFunc func() time.Time) error {
	intermediates := x509.NewCertPool()
	for _, certificate := range certificates[1:] {
		intermediates.AddCert(certificate)
	}
	verifyOptions := x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if timeFunc != nil {
		verifyOptions.CurrentTime = timeFunc()
	}
	verifiedChains, err := certificates[0].Verify(verifyOptions)
	if err != nil {
		return E.Cause(err, "verify EAP-TLS server certificate chain")
	}
	if !certificateChainsUseStrongKeys(verifiedChains) {
		return E.New("EAP-TLS server certificate chain uses a weak or unsupported public key")
	}
	if serverIdentity == nil {
		return nil
	}
	err = verifyCertificateIdentity(certificates[0], serverIdentity)
	if err != nil {
		return E.Cause(err, "verify EAP-TLS server certificate identity")
	}
	return nil
}

type eapTLSClientState uint8

const (
	eapTLSClientStateExpectIdentity eapTLSClientState = iota
	eapTLSClientStateExpectStart
	eapTLSClientStateHandshake
	eapTLSClientStateExpectResult
	eapTLSClientStateComplete
	eapTLSClientStateRejected
)

type eapTLSClient struct {
	configuration *tls.Config
	identity      []byte
	state         eapTLSClientState
	identifier    uint8
	session       *eapTLSSession
	sender        eapTLSFragmentSender
	receiver      eapTLSFragmentReceiver
	messageCount  int
	key           [eapTLSMasterSessionKeySize]byte
	keyLoaded     bool
}

func (c *eapTLSClient) process(requestData []byte) ([]byte, bool, error) {
	if c.state == eapTLSClientStateComplete || c.state == eapTLSClientStateRejected {
		return nil, false, E.New("EAP-TLS client exchange is finished")
	}
	request, err := parseEAPPacket(requestData)
	if err != nil {
		return nil, false, err
	}
	if request.code == eapCodeFailure {
		c.state = eapTLSClientStateRejected
		return nil, false, ErrClientAuthenticationFailed
	}
	if c.state == eapTLSClientStateExpectResult {
		if request.code != eapCodeSuccess || request.identifier != c.identifier {
			return nil, false, E.New("expected matching EAP success result")
		}
		c.state = eapTLSClientStateComplete
		return nil, true, nil
	}
	if request.code != eapCodeRequest {
		return nil, false, E.New("EAP-TLS client received a non-request EAP packet")
	}
	c.messageCount++
	if c.messageCount > eapTLSMaximumMessageCount {
		return nil, false, E.New("EAP-TLS exchange exceeds ", eapTLSMaximumMessageCount, " messages")
	}
	switch c.state {
	case eapTLSClientStateExpectIdentity:
		if request.packetType == eapTypeTLS {
			return c.processStartRequest(request)
		}
		return c.processIdentityRequest(request)
	case eapTLSClientStateExpectStart:
		return c.processStartRequest(request)
	case eapTLSClientStateHandshake:
		return c.processHandshakeRequest(request)
	default:
		return nil, false, E.New("invalid EAP-TLS client state: ", uint8(c.state))
	}
}

func (c *eapTLSClient) processIdentityRequest(request *eapPacket) ([]byte, bool, error) {
	if request.packetType != eapTypeIdentity {
		return nil, false, E.New("expected EAP identity request, got type ", uint8(request.packetType))
	}
	response := &eapPacket{
		code:       eapCodeResponse,
		identifier: request.identifier,
		packetType: eapTypeIdentity,
		typeData:   append([]byte(nil), c.identity...),
	}
	c.identifier = request.identifier
	c.state = eapTLSClientStateExpectStart
	return response.marshalBinary(), false, nil
}

func (c *eapTLSClient) processStartRequest(request *eapPacket) ([]byte, bool, error) {
	if request.packetType != eapTypeTLS {
		response := &eapPacket{
			code:       eapCodeResponse,
			identifier: request.identifier,
			packetType: eapTypeNak,
			typeData:   []byte{byte(eapTypeTLS)},
		}
		c.identifier = request.identifier
		c.state = eapTLSClientStateExpectStart
		return response.marshalBinary(), false, nil
	}
	packet, err := parseEAPTLSPacket(request)
	if err != nil {
		return nil, false, err
	}
	if packet.flags&eapTLSFlagStart == 0 {
		return nil, false, E.New("expected EAP-TLS start request")
	}
	c.session = newEAPTLSSession(c.configuration, true)
	status, outbound, err := c.session.wait()
	if err != nil {
		return nil, false, E.Cause(err, "start EAP-TLS handshake")
	}
	if status != eapTLSStatusNeedInput || len(outbound) == 0 {
		return nil, false, E.New("EAP-TLS client did not produce a handshake message")
	}
	c.sender.reset(outbound)
	c.state = eapTLSClientStateHandshake
	return c.sendFragment(request.identifier)
}

func (c *eapTLSClient) processHandshakeRequest(request *eapPacket) ([]byte, bool, error) {
	if request.packetType != eapTypeTLS {
		return nil, false, E.New("expected EAP-TLS request, got type ", uint8(request.packetType))
	}
	packet, err := parseEAPTLSPacket(request)
	if err != nil {
		return nil, false, err
	}
	if c.sender.hasPending() {
		if !packet.isAcknowledgement() {
			return nil, false, E.New("expected EAP-TLS fragment acknowledgement")
		}
		return c.sendFragment(request.identifier)
	}
	complete, err := c.receiver.accept(packet)
	if err != nil {
		return nil, false, err
	}
	if !complete {
		return c.sendAcknowledgement(request.identifier)
	}
	message := c.receiver.take()
	if len(message) == 0 {
		return nil, false, E.New("empty EAP-TLS handshake message")
	}
	status, outbound, err := c.session.advance(message)
	if err != nil {
		return nil, false, E.Cause(err, "process EAP-TLS handshake message")
	}
	if status == eapTLSStatusNeedInput {
		if len(outbound) == 0 {
			return c.sendAcknowledgement(request.identifier)
		}
		c.sender.reset(outbound)
		return c.sendFragment(request.identifier)
	}
	err = c.completeHandshake()
	if err != nil {
		return nil, false, err
	}
	if len(outbound) != 0 {
		c.sender.reset(outbound)
		return c.sendFragment(request.identifier)
	}
	return c.sendAcknowledgement(request.identifier)
}

func (c *eapTLSClient) completeHandshake() error {
	key, err := c.session.masterSessionKey()
	if err != nil {
		return err
	}
	copy(c.key[:], key)
	c.keyLoaded = true
	return nil
}

func (c *eapTLSClient) sendFragment(identifier uint8) ([]byte, bool, error) {
	responseData, err := c.sender.next(eapCodeResponse, identifier)
	if err != nil {
		return nil, false, err
	}
	c.identifier = identifier
	if c.keyLoaded && !c.sender.hasPending() {
		c.state = eapTLSClientStateExpectResult
	}
	return responseData, false, nil
}

func (c *eapTLSClient) sendAcknowledgement(identifier uint8) ([]byte, bool, error) {
	response := &eapTLSPacket{code: eapCodeResponse, identifier: identifier}
	c.identifier = identifier
	if c.keyLoaded {
		c.state = eapTLSClientStateExpectResult
	}
	return response.marshalBinary(), false, nil
}

func (c *eapTLSClient) masterSessionKey() []byte {
	return c.key[:]
}

func (c *eapTLSClient) close() {
	if c.session != nil {
		c.session.pipe.Close()
	}
}
