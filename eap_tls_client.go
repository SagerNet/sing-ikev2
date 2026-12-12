package ikev2

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type eapTLSClientCredentials struct {
	certificate      *tls.Certificate
	trust            *certificateTrust
	serverIdentity   *identificationPayload
	identity         []byte
	defaultInitiator *identificationPayload
	timeFunc         func() time.Time
}

func loadEAPTLSClientCredentials(options ClientOptions, outerTrust *certificateTrust) (*eapTLSClientCredentials, error) {
	eapTLSOptions := options.Authentication.EAPTLS
	if len(eapTLSOptions.Certificate) == 0 || len(eapTLSOptions.Key) == 0 {
		return nil, E.New("EAP-TLS requires a client certificate and key")
	}
	keyPair, err := tls.X509KeyPair(eapTLSOptions.Certificate, eapTLSOptions.Key)
	if err != nil {
		return nil, E.Cause(err, "load EAP-TLS client certificate")
	}
	certificate, err := certificateWithLeaf(&keyPair)
	if err != nil {
		return nil, E.Cause(err, "parse EAP-TLS client certificate")
	}
	if !certificateAllowsSignatures(certificate.Leaf) {
		return nil, E.New("EAP-TLS client certificate is not valid for digital signatures")
	}
	if !certificatePermitsExtKeyUsage(certificate.Leaf, x509.ExtKeyUsageClientAuth) {
		return nil, E.New("EAP-TLS client certificate extended key usage does not permit TLS client authentication")
	}
	credentials := &eapTLSClientCredentials{
		certificate: certificate,
		trust:       outerTrust,
		timeFunc:    options.Time,
	}
	if len(eapTLSOptions.CertificateAuthority) > 0 {
		credentials.trust, err = loadCertificateTrust(eapTLSOptions.CertificateAuthority, nil)
		if err != nil {
			return nil, E.Cause(err, "load EAP-TLS server certificate authority")
		}
	}
	switch {
	case eapTLSOptions.ServerName != "":
		address, parseErr := netip.ParseAddr(eapTLSOptions.ServerName)
		if parseErr == nil {
			credentials.serverIdentity = newAddressIdentification(payloadTypeIdentificationResponder, address)
		} else {
			credentials.serverIdentity = &identificationPayload{kind: payloadTypeIdentificationResponder, identificationType: identificationTypeFQDN, data: []byte(eapTLSOptions.ServerName)}
		}
	case options.RemoteID != "":
		credentials.serverIdentity, err = buildIdentificationPayload(payloadTypeIdentificationResponder, options.RemoteID)
		if err != nil {
			return nil, E.Cause(err, "parse remote ID")
		}
	case options.Server.IsDomain():
		credentials.serverIdentity = &identificationPayload{kind: payloadTypeIdentificationResponder, identificationType: identificationTypeFQDN, data: []byte(options.Server.Fqdn)}
	default:
		credentials.serverIdentity = newAddressIdentification(payloadTypeIdentificationResponder, options.Server.Addr)
	}
	err = validateIdentificationSemantics(credentials.serverIdentity)
	if err != nil {
		return nil, E.Cause(err, "parse EAP-TLS server name")
	}
	if eapTLSOptions.Identity != "" {
		if len(eapTLSOptions.Identity) > eapMaximumIdentityLength {
			return nil, E.New("EAP-TLS identity exceeds 256 bytes")
		}
		credentials.identity = []byte(eapTLSOptions.Identity)
		credentials.defaultInitiator = buildEAPInitiatorIdentity(eapTLSOptions.Identity)
	} else {
		credentials.defaultInitiator, err = buildCertificateLocalIdentity(certificate.Leaf, "", nil, payloadTypeIdentificationInitiator)
		if err != nil {
			return nil, E.Cause(err, "derive EAP-TLS identity from certificate")
		}
		credentials.identity = []byte(identificationText(credentials.defaultInitiator))
	}
	return credentials, nil
}

func (c *eapTLSClientCredentials) newClient() *eapClient {
	return &eapClient{
		identity:   c.identity,
		methodType: eapTypeTLS,
		method: &eapTLSClient{configuration: &tls.Config{
			Certificates:       []tls.Certificate{*c.certificate},
			InsecureSkipVerify: true,
			Time:               c.timeFunc,
			MinVersion:         tls.VersionTLS12,
			VerifyConnection:   c.verifyServerCertificate,
		}},
	}
}

func (c *eapTLSClientCredentials) verifyServerCertificate(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 {
		return E.New("EAP-TLS server did not present a certificate")
	}
	_, err := verifyCertificateChain(state.PeerCertificates, c.trust, "", x509.ExtKeyUsageServerAuth, c.timeFunc)
	if err != nil {
		return E.Cause(err, "verify EAP-TLS server certificate chain")
	}
	err = verifyCertificateIdentity(state.PeerCertificates[0], c.serverIdentity)
	if err != nil {
		return E.Cause(err, "verify EAP-TLS server certificate identity")
	}
	return nil
}

type eapTLSClientState uint8

const (
	eapTLSClientStateExpectStart eapTLSClientState = iota
	eapTLSClientStateHandshake
	eapTLSClientStateExpectResult
	eapTLSClientStateComplete
	eapTLSClientStateRejected
)

type eapTLSClient struct {
	configuration *tls.Config
	state         eapTLSClientState
	identifier    uint8
	session       *eapTLSSession
	sender        eapTLSFragmentSender
	receiver      eapTLSFragmentReceiver
	messageCount  int
	key           [eapTLSMasterSessionKeySize]byte
	keyLoaded     bool
}

func (c *eapTLSClient) process(request *eapPacket) (*eapPacket, bool, error) {
	if c.state == eapTLSClientStateComplete || c.state == eapTLSClientStateRejected {
		return nil, false, E.New("EAP-TLS client exchange is finished")
	}
	if request.code == eapCodeSuccess {
		if c.state != eapTLSClientStateExpectResult || request.identifier != c.identifier {
			return nil, false, E.New("unexpected EAP success")
		}
		c.state = eapTLSClientStateComplete
		return nil, true, nil
	}
	c.messageCount++
	if c.messageCount > eapTLSMaximumMessageCount {
		return nil, false, E.New("EAP-TLS exchange exceeds ", eapTLSMaximumMessageCount, " messages")
	}
	switch c.state {
	case eapTLSClientStateExpectStart:
		return c.processStartRequest(request)
	case eapTLSClientStateHandshake:
		return c.processHandshakeRequest(request)
	default:
		return nil, false, E.New("unexpected EAP-TLS request while awaiting the EAP result")
	}
}

func (c *eapTLSClient) processStartRequest(request *eapPacket) (*eapPacket, bool, error) {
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

func (c *eapTLSClient) processHandshakeRequest(request *eapPacket) (*eapPacket, bool, error) {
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
	copy(c.key[:], c.session.masterSessionKey())
	c.keyLoaded = true
	if len(outbound) != 0 {
		c.sender.reset(outbound)
		return c.sendFragment(request.identifier)
	}
	return c.sendAcknowledgement(request.identifier)
}

func (c *eapTLSClient) sendFragment(identifier uint8) (*eapPacket, bool, error) {
	response := c.sender.next(eapCodeResponse, identifier)
	c.identifier = identifier
	if c.keyLoaded && !c.sender.hasPending() {
		c.state = eapTLSClientStateExpectResult
	}
	return response, false, nil
}

func (c *eapTLSClient) sendAcknowledgement(identifier uint8) (*eapPacket, bool, error) {
	response := &eapTLSPacket{code: eapCodeResponse, identifier: identifier}
	c.identifier = identifier
	if c.keyLoaded {
		c.state = eapTLSClientStateExpectResult
	}
	return response.toEAPPacket(), false, nil
}

func (c *eapTLSClient) masterSessionKey() []byte {
	return c.key[:]
}

func (c *eapTLSClient) Close() error {
	if c.session != nil {
		return c.session.pipe.Close()
	}
	return nil
}
