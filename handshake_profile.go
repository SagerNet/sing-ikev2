package ikev2

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const initiatorKeyIDLength = 16

type initiatorAuthenticationMethod uint8

const (
	initiatorAuthenticationPresharedKey initiatorAuthenticationMethod = iota
	initiatorAuthenticationCertificate
	initiatorAuthenticationEAP
)

type initiatorProfile struct {
	ctx            context.Context
	logger         logger.ContextLogger
	timeFunc       func() time.Time
	policy         *proposalPolicy
	method         initiatorAuthenticationMethod
	localIdentity  *identificationPayload
	remoteIdentity *identificationPayload
	serverName     string
	presharedKey   []byte
	certificate    *tls.Certificate
	serverTrust    *certificateTrust
	newEAPClient   func() *eapClient
}

func newInitiatorProfile(options ClientOptions, policy *proposalPolicy) (*initiatorProfile, error) {
	authentication := options.Authentication
	usesPresharedKey := len(authentication.PresharedKey) > 0
	usesCertificate := len(authentication.Certificate) > 0 || len(authentication.Key) > 0
	usesMSCHAPv2 := authentication.Username != "" || authentication.Password != ""
	usesEAPTLS := authentication.EAPTLS != nil
	if len(common.Filter([]bool{usesPresharedKey, usesCertificate, usesMSCHAPv2, usesEAPTLS}, func(used bool) bool {
		return used
	})) != 1 {
		return nil, E.New("exactly one client authentication method must be configured")
	}
	profile := &initiatorProfile{
		ctx:      options.Context,
		logger:   options.Logger,
		timeFunc: options.Time,
		policy:   policy,
	}
	var err error
	if options.RemoteID != "" {
		profile.remoteIdentity, err = buildIdentificationPayload(payloadTypeIdentificationResponder, options.RemoteID)
		if err != nil {
			return nil, E.Cause(err, "parse remote ID")
		}
	} else {
		profile.serverName = options.Server.AddrString()
	}
	if options.LocalID != "" {
		profile.localIdentity, err = buildIdentificationPayload(payloadTypeIdentificationInitiator, options.LocalID)
		if err != nil {
			return nil, E.Cause(err, "parse local ID")
		}
	}
	if usesPresharedKey {
		profile.method = initiatorAuthenticationPresharedKey
		profile.presharedKey = authentication.PresharedKey
		if profile.localIdentity == nil {
			keyID := make([]byte, initiatorKeyIDLength)
			rand.Read(keyID)
			profile.localIdentity = &identificationPayload{kind: payloadTypeIdentificationInitiator, identificationType: identificationTypeKeyID, data: keyID}
		}
		return profile, nil
	}
	profile.serverTrust, err = loadCertificateTrust(options.CertificateAuthority, options.RootCAs)
	if err != nil {
		return nil, E.Cause(err, "load server certificate authority")
	}
	switch {
	case usesCertificate:
		profile.method = initiatorAuthenticationCertificate
		profile.certificate, err = loadIKECredentials(authentication.Certificate, authentication.Key, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return nil, E.Cause(err, "load client certificate")
		}
		profile.localIdentity, err = buildCertificateLocalIdentity(profile.certificate.Leaf, options.LocalID, nil, payloadTypeIdentificationInitiator)
		if err != nil {
			return nil, E.Cause(err, "derive client identity from certificate")
		}
	case usesMSCHAPv2:
		profile.method = initiatorAuthenticationEAP
		credentials, err := loadEAPMSCHAPv2ClientCredentials(authentication.Username, authentication.Password)
		if err != nil {
			return nil, err
		}
		profile.newEAPClient = credentials.newClient
		if profile.localIdentity == nil {
			profile.localIdentity = buildEAPInitiatorIdentity(authentication.Username)
		}
	default:
		profile.method = initiatorAuthenticationEAP
		credentials, err := loadEAPTLSClientCredentials(options, profile.serverTrust)
		if err != nil {
			return nil, err
		}
		profile.newEAPClient = credentials.newClient
		if profile.localIdentity == nil {
			profile.localIdentity = credentials.defaultInitiator
		}
	}
	return profile, nil
}

type responderProfile struct {
	ctx           context.Context
	logger        logger.ContextLogger
	timeFunc      func() time.Time
	policy        *proposalPolicy
	configuration *serverConfiguration
	localIdentity *identificationPayload
	certificates  *serverCertificateSource
	presharedKey  []byte
	clientTrust   *certificateTrust
	eapUsers      map[string][16]byte
	eapTLSTrust   *certificateTrust
}

func newResponderProfile(options ServerOptions, policy *proposalPolicy) (*responderProfile, error) {
	authentication := options.Authentication
	usesCertificateAuthentication := len(authentication.ClientCertificateAuthority) > 0
	usesMSCHAPv2 := len(authentication.Users) > 0
	usesEAPTLS := authentication.EAPTLS != nil
	if len(authentication.PresharedKey) == 0 && !usesCertificateAuthentication && !usesMSCHAPv2 && !usesEAPTLS {
		return nil, E.New("missing client authentication: pre-shared key, client certificate authority, users, or EAP-TLS")
	}
	profile := &responderProfile{
		ctx:          options.Context,
		logger:       options.Logger,
		timeFunc:     options.Time,
		policy:       policy,
		presharedKey: authentication.PresharedKey,
	}
	var err error
	profile.configuration, err = newServerConfiguration(options)
	if err != nil {
		return nil, err
	}
	profile.certificates, err = newServerCertificateSource(options.Certificate, options.Key, options.GetCertificate, options.LocalID)
	if err != nil {
		return nil, err
	}
	if profile.certificates == nil {
		if usesCertificateAuthentication || usesMSCHAPv2 || usesEAPTLS {
			return nil, E.New("client certificate and EAP authentication require a server certificate")
		}
		if options.LocalID != "" {
			profile.localIdentity, err = buildIdentificationPayload(payloadTypeIdentificationResponder, options.LocalID)
			if err != nil {
				return nil, E.Cause(err, "parse local ID")
			}
		}
	}
	if usesCertificateAuthentication {
		profile.clientTrust, err = loadCertificateTrust(authentication.ClientCertificateAuthority, nil)
		if err != nil {
			return nil, E.Cause(err, "load client certificate authority")
		}
	}
	if usesMSCHAPv2 {
		profile.eapUsers, err = loadEAPMSCHAPv2Users(authentication.Users)
		if err != nil {
			return nil, err
		}
	}
	if usesEAPTLS {
		if len(authentication.EAPTLS.ClientCertificateAuthority) == 0 {
			return nil, E.New("EAP-TLS requires a client certificate authority")
		}
		profile.eapTLSTrust, err = loadCertificateTrust(authentication.EAPTLS.ClientCertificateAuthority, nil)
		if err != nil {
			return nil, E.Cause(err, "load EAP-TLS client certificate authority")
		}
		if profile.certificates.static != nil && !certificatePermitsExtKeyUsage(profile.certificates.static.Leaf, x509.ExtKeyUsageServerAuth) {
			return nil, E.New("EAP-TLS server certificate extended key usage does not permit TLS server authentication")
		}
	}
	return profile, nil
}

func (p *responderProfile) eapMethods(certificate *tls.Certificate) []eapServerMethodConstructor {
	var constructors []eapServerMethodConstructor
	if p.eapUsers != nil {
		constructors = append(constructors, eapServerMethodConstructor{
			methodType: eapTypeMSCHAPv2,
			newMethod: func() (eapServerMethod, error) {
				return &eapMSCHAPv2Server{passwordHashes: p.eapUsers}, nil
			},
		})
	}
	if p.eapTLSTrust != nil {
		constructors = append(constructors, eapServerMethodConstructor{
			methodType: eapTypeTLS,
			newMethod: func() (eapServerMethod, error) {
				return newEAPTLSServer(certificate, p.eapTLSTrust, p.timeFunc)
			},
		})
	}
	return constructors
}
