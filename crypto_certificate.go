package ikev2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

var (
	oidSignatureSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSignatureSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSignatureSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidSignatureRSASSAPSS       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidSignatureECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSignatureECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidSignatureECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidSignatureEd25519         = asn1.ObjectIdentifier{1, 3, 101, 112}
	oidMaskGenerationMGF1       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidHashSHA256               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidHashSHA384               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidHashSHA512               = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

type signatureHashAlgorithm uint16

const (
	signatureHashAlgorithmSHA256   signatureHashAlgorithm = 2
	signatureHashAlgorithmSHA384   signatureHashAlgorithm = 3
	signatureHashAlgorithmSHA512   signatureHashAlgorithm = 4
	signatureHashAlgorithmIdentity signatureHashAlgorithm = 5
)

type rsaSignaturePadding uint8

const (
	rsaSignaturePaddingPKCS1 rsaSignaturePadding = iota
	rsaSignaturePaddingPSS
)

type certificateTrust struct {
	roots       *x509.CertPool
	authorities []*x509.Certificate
}

type signatureScheme struct {
	algorithm      asn1.ObjectIdentifier
	publicKey      x509.PublicKeyAlgorithm
	rsaPadding     rsaSignaturePadding
	hash           crypto.Hash
	hashID         signatureHashAlgorithm
	pssSaltLength  int
	nullParameters bool
}

var signatureSchemes = []signatureScheme{
	{algorithm: oidSignatureSHA256WithRSA, publicKey: x509.RSA, hash: crypto.SHA256, hashID: signatureHashAlgorithmSHA256, nullParameters: true},
	{algorithm: oidSignatureSHA384WithRSA, publicKey: x509.RSA, hash: crypto.SHA384, hashID: signatureHashAlgorithmSHA384, nullParameters: true},
	{algorithm: oidSignatureSHA512WithRSA, publicKey: x509.RSA, hash: crypto.SHA512, hashID: signatureHashAlgorithmSHA512, nullParameters: true},
	{algorithm: oidSignatureRSASSAPSS, publicKey: x509.RSA, rsaPadding: rsaSignaturePaddingPSS, hash: crypto.SHA256, hashID: signatureHashAlgorithmSHA256},
	{algorithm: oidSignatureRSASSAPSS, publicKey: x509.RSA, rsaPadding: rsaSignaturePaddingPSS, hash: crypto.SHA384, hashID: signatureHashAlgorithmSHA384},
	{algorithm: oidSignatureRSASSAPSS, publicKey: x509.RSA, rsaPadding: rsaSignaturePaddingPSS, hash: crypto.SHA512, hashID: signatureHashAlgorithmSHA512},
	{algorithm: oidSignatureECDSAWithSHA256, publicKey: x509.ECDSA, hash: crypto.SHA256, hashID: signatureHashAlgorithmSHA256},
	{algorithm: oidSignatureECDSAWithSHA384, publicKey: x509.ECDSA, hash: crypto.SHA384, hashID: signatureHashAlgorithmSHA384},
	{algorithm: oidSignatureECDSAWithSHA512, publicKey: x509.ECDSA, hash: crypto.SHA512, hashID: signatureHashAlgorithmSHA512},
	{algorithm: oidSignatureEd25519, publicKey: x509.Ed25519, hashID: signatureHashAlgorithmIdentity},
}

type signatureHashIdentifier struct {
	oid  asn1.ObjectIdentifier
	hash crypto.Hash
}

var signatureHashIdentifiers = []signatureHashIdentifier{
	{oidHashSHA256, crypto.SHA256},
	{oidHashSHA384, crypto.SHA384},
	{oidHashSHA512, crypto.SHA512},
}

type rsaPSSParameters struct {
	Hash         pkix.AlgorithmIdentifier `asn1:"explicit,tag:0,optional"`
	MGF          pkix.AlgorithmIdentifier `asn1:"explicit,tag:1,optional"`
	SaltLength   int                      `asn1:"explicit,tag:2,optional,default:20"`
	TrailerField int                      `asn1:"explicit,tag:3,optional,default:1"`
}

func signatureHashOID(hash crypto.Hash) asn1.ObjectIdentifier {
	return common.Find(signatureHashIdentifiers, func(candidate signatureHashIdentifier) bool {
		return candidate.hash == hash
	}).oid
}

func signatureHashFromAlgorithmIdentifier(identifier pkix.AlgorithmIdentifier) (crypto.Hash, error) {
	if len(identifier.Algorithm) == 0 {
		return 0, E.New("RSASSA-PSS with default SHA-1 hash is not supported")
	}
	found := common.Find(signatureHashIdentifiers, func(candidate signatureHashIdentifier) bool {
		return candidate.oid.Equal(identifier.Algorithm)
	})
	if found.hash != 0 {
		return found.hash, nil
	}
	return 0, E.New("unsupported RSASSA-PSS hash algorithm: ", identifier.Algorithm.String())
}

func (s signatureScheme) marshalAlgorithmIdentifier() []byte {
	identifier := pkix.AlgorithmIdentifier{Algorithm: s.algorithm}
	switch {
	case s.rsaPadding == rsaSignaturePaddingPSS:
		hashIdentifier := pkix.AlgorithmIdentifier{Algorithm: signatureHashOID(s.hash), Parameters: asn1.NullRawValue}
		encodedHashIdentifier, _ := asn1.Marshal(hashIdentifier)
		parameters, _ := asn1.Marshal(rsaPSSParameters{
			Hash:         hashIdentifier,
			MGF:          pkix.AlgorithmIdentifier{Algorithm: oidMaskGenerationMGF1, Parameters: asn1.RawValue{FullBytes: encodedHashIdentifier}},
			SaltLength:   s.hash.Size(),
			TrailerField: 1,
		})
		identifier.Parameters = asn1.RawValue{FullBytes: parameters}
	case s.nullParameters:
		identifier.Parameters = asn1.NullRawValue
	}
	encodedIdentifier, _ := asn1.Marshal(identifier)
	return encodedIdentifier
}

func parseSignatureAlgorithmIdentifier(data []byte) (signatureScheme, error) {
	var identifier pkix.AlgorithmIdentifier
	_, err := asn1.Unmarshal(data, &identifier)
	if err != nil {
		return signatureScheme{}, E.Cause(err, "parse signature AlgorithmIdentifier")
	}
	if !identifier.Algorithm.Equal(oidSignatureRSASSAPSS) {
		index := slices.IndexFunc(signatureSchemes, func(scheme signatureScheme) bool {
			return scheme.algorithm.Equal(identifier.Algorithm)
		})
		if index == -1 {
			return signatureScheme{}, E.New("unsupported signature algorithm: ", identifier.Algorithm.String())
		}
		return signatureSchemes[index], nil
	}
	var parameters rsaPSSParameters
	_, err = asn1.Unmarshal(identifier.Parameters.FullBytes, &parameters)
	if err != nil {
		return signatureScheme{}, E.Cause(err, "parse RSASSA-PSS parameters")
	}
	hash, err := signatureHashFromAlgorithmIdentifier(parameters.Hash)
	if err != nil {
		return signatureScheme{}, err
	}
	if !parameters.MGF.Algorithm.Equal(oidMaskGenerationMGF1) {
		return signatureScheme{}, E.New("unsupported RSASSA-PSS mask generation function")
	}
	var maskHashIdentifier pkix.AlgorithmIdentifier
	_, err = asn1.Unmarshal(parameters.MGF.Parameters.FullBytes, &maskHashIdentifier)
	if err != nil {
		return signatureScheme{}, E.Cause(err, "parse RSASSA-PSS MGF1 parameters")
	}
	maskHash, err := signatureHashFromAlgorithmIdentifier(maskHashIdentifier)
	if err != nil {
		return signatureScheme{}, err
	}
	if maskHash != hash {
		return signatureScheme{}, E.New("RSASSA-PSS MGF1 hash differs from the message hash")
	}
	index := slices.IndexFunc(signatureSchemes, func(scheme signatureScheme) bool {
		return scheme.rsaPadding == rsaSignaturePaddingPSS && scheme.hash == hash
	})
	scheme := signatureSchemes[index]
	scheme.pssSaltLength = parameters.SaltLength
	return scheme, nil
}

type ecdsaCurve struct {
	curve           elliptic.Curve
	legacyMethod    authenticationMethod
	hash            crypto.Hash
	hashID          signatureHashAlgorithm
	componentLength int
}

var ecdsaCurves = []ecdsaCurve{
	{elliptic.P256(), authenticationMethodECDSASHA256P256, crypto.SHA256, signatureHashAlgorithmSHA256, 32},
	{elliptic.P384(), authenticationMethodECDSASHA384P384, crypto.SHA384, signatureHashAlgorithmSHA384, 48},
	{elliptic.P521(), authenticationMethodECDSASHA512P521, crypto.SHA512, signatureHashAlgorithmSHA512, 66},
}

func findECDSACurve(curve elliptic.Curve) (ecdsaCurve, error) {
	index := slices.IndexFunc(ecdsaCurves, func(candidate ecdsaCurve) bool {
		return candidate.curve == curve
	})
	if index == -1 {
		return ecdsaCurve{}, E.New("unsupported ECDSA certificate curve: ", curve.Params().Name)
	}
	return ecdsaCurves[index], nil
}

func loadIKECredentials(certificatePEM, keyPEM []byte) (*tls.Certificate, error) {
	credentials, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return validateIKECredentials(&credentials)
}

func certificateWithLeaf(credentials *tls.Certificate) (*tls.Certificate, error) {
	if len(credentials.Certificate) == 0 {
		return nil, E.New("certificate chain is empty")
	}
	if credentials.Leaf == nil {
		leaf, err := x509.ParseCertificate(credentials.Certificate[0])
		if err != nil {
			return nil, E.Cause(err, "parse certificate")
		}
		copied := *credentials
		copied.Leaf = leaf
		credentials = &copied
	}
	return credentials, nil
}

func validateIKECredentials(credentials *tls.Certificate) (*tls.Certificate, error) {
	if _, isSigner := credentials.PrivateKey.(crypto.Signer); !isSigner {
		return nil, E.New("certificate private key cannot sign")
	}
	credentials, err := certificateWithLeaf(credentials)
	if err != nil {
		return nil, err
	}
	err = validateIKESigningKey(credentials.Leaf)
	if err != nil {
		return nil, err
	}
	return credentials, nil
}

func loadCertificateTrust(authorityPEM []byte, rootCAs *x509.CertPool) (*certificateTrust, error) {
	if len(authorityPEM) == 0 {
		return &certificateTrust{roots: rootCAs}, nil
	}
	trust := &certificateTrust{roots: x509.NewCertPool()}
	for remaining := authorityPEM; ; {
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, E.Cause(err, "parse certificate authority")
		}
		trust.roots.AddCert(certificate)
		trust.authorities = append(trust.authorities, certificate)
	}
	if len(trust.authorities) == 0 {
		return nil, E.New("no certificate found in certificate authority")
	}
	return trust, nil
}

func validateIKESigningKey(certificate *x509.Certificate) error {
	switch typedKey := certificate.PublicKey.(type) {
	case *rsa.PublicKey, ed25519.PublicKey:
		return nil
	case *ecdsa.PublicKey:
		_, err := findECDSACurve(typedKey.Curve)
		return err
	default:
		return E.New("unsupported certificate public key type")
	}
}

func buildCertificateLocalIdentity(certificate *x509.Certificate, configured *identificationPayload, requested *identificationPayload, kind payloadType) (*identificationPayload, error) {
	selected := configured
	if selected == nil && requested != nil && verifyCertificateIdentity(certificate, requested) == nil {
		selected = requested
	}
	if selected != nil {
		identity := &identificationPayload{kind: kind, identificationType: selected.identificationType, data: selected.data}
		if identity.identificationType == identificationTypeASN1DN && equalDistinguishedNames(certificate.RawSubject, identity.data) {
			identity.data = certificate.RawSubject
		}
		return identity, nil
	}
	dnsNameIndex := slices.IndexFunc(certificate.DNSNames, func(name string) bool {
		return !strings.Contains(name, "*")
	})
	switch {
	case dnsNameIndex != -1:
		return &identificationPayload{kind: kind, identificationType: identificationTypeFQDN, data: []byte(certificate.DNSNames[dnsNameIndex])}, nil
	case len(certificate.IPAddresses) != 0:
		address, loaded := netip.AddrFromSlice(certificate.IPAddresses[0])
		if !loaded {
			return nil, E.New("certificate contains an invalid IP subject alternative name")
		}
		return newAddressIdentification(kind, address), nil
	case len(certificate.EmailAddresses) != 0:
		return &identificationPayload{kind: kind, identificationType: identificationTypeRFC822, data: []byte(certificate.EmailAddresses[0])}, nil
	case len(certificate.Subject.Names) != 0:
		return &identificationPayload{kind: kind, identificationType: identificationTypeASN1DN, data: slices.Clone(certificate.RawSubject)}, nil
	default:
		return nil, E.New("certificate has no DNS, IP, email, or non-empty subject identity")
	}
}

func certificatePeerIdentity(certificate *x509.Certificate, claimed *identificationPayload) string {
	identity, err := buildCertificateLocalIdentity(certificate, nil, claimed, payloadTypeIdentificationInitiator)
	if err != nil {
		return "#" + certificate.SerialNumber.Text(16)
	}
	return identificationText(identity)
}

type serverCertificateSource struct {
	static         *tls.Certificate
	getCertificate func(hello *tls.ClientHelloInfo) (*tls.Certificate, error)
	localIdentity  *identificationPayload
}

func newServerCertificateSource(certificate, key []byte, getCertificate func(hello *tls.ClientHelloInfo) (*tls.Certificate, error), localIdentity *identificationPayload) (*serverCertificateSource, error) {
	staticSet := len(certificate) > 0 || len(key) > 0
	if staticSet && getCertificate != nil {
		return nil, E.New("server certificate and GetCertificate cannot be configured together")
	}
	if getCertificate != nil {
		return &serverCertificateSource{getCertificate: getCertificate, localIdentity: localIdentity}, nil
	}
	if !staticSet {
		return nil, nil
	}
	if len(certificate) == 0 || len(key) == 0 {
		return nil, E.New("server certificate and key must be configured together")
	}
	credentials, err := loadIKECredentials(certificate, key)
	if err != nil {
		return nil, E.Cause(err, "load server certificate")
	}
	_, err = buildCertificateLocalIdentity(credentials.Leaf, localIdentity, nil, payloadTypeIdentificationResponder)
	if err != nil {
		return nil, E.Cause(err, "derive server identity from certificate")
	}
	return &serverCertificateSource{static: credentials, localIdentity: localIdentity}, nil
}

func (s *serverCertificateSource) resolve(requested *identificationPayload, localAddress netip.AddrPort, remoteAddress netip.AddrPort) (*tls.Certificate, *identificationPayload, error) {
	credentials := s.static
	if credentials == nil {
		hello := &tls.ClientHelloInfo{
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			SupportedCurves: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
			SupportedPoints: []uint8{0},
			SignatureSchemes: []tls.SignatureScheme{
				tls.ECDSAWithP256AndSHA256,
				tls.ECDSAWithP384AndSHA384,
				tls.ECDSAWithP521AndSHA512,
				tls.Ed25519,
				tls.PSSWithSHA256,
				tls.PSSWithSHA384,
				tls.PSSWithSHA512,
				tls.PKCS1WithSHA256,
				tls.PKCS1WithSHA384,
				tls.PKCS1WithSHA512,
			},
			SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
			Conn: &certificateHelloConn{
				localAddress:  net.UDPAddrFromAddrPort(localAddress),
				remoteAddress: net.UDPAddrFromAddrPort(remoteAddress),
			},
		}
		if requested != nil && requested.identificationType == identificationTypeFQDN {
			hello.ServerName = string(requested.data)
		}
		certificate, err := s.getCertificate(hello)
		if err != nil {
			return nil, nil, E.Cause(err, "get server certificate")
		}
		if certificate == nil {
			return nil, nil, E.New("get server certificate: no certificate returned")
		}
		credentials, err = validateIKECredentials(certificate)
		if err != nil {
			return nil, nil, E.Cause(err, "validate server certificate")
		}
	}
	identity, err := buildCertificateLocalIdentity(credentials.Leaf, s.localIdentity, requested, payloadTypeIdentificationResponder)
	if err != nil {
		return nil, nil, E.Cause(err, "derive server identity from certificate")
	}
	return credentials, identity, nil
}

type certificateHelloConn struct {
	localAddress  net.Addr
	remoteAddress net.Addr
}

func (c *certificateHelloConn) Read([]byte) (int, error) {
	return 0, os.ErrInvalid
}

func (c *certificateHelloConn) Write([]byte) (int, error) {
	return 0, os.ErrInvalid
}

func (c *certificateHelloConn) Close() error {
	return nil
}

func (c *certificateHelloConn) LocalAddr() net.Addr {
	return c.localAddress
}

func (c *certificateHelloConn) RemoteAddr() net.Addr {
	return c.remoteAddress
}

func (c *certificateHelloConn) SetDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *certificateHelloConn) SetReadDeadline(time.Time) error {
	return os.ErrInvalid
}

func (c *certificateHelloConn) SetWriteDeadline(time.Time) error {
	return os.ErrInvalid
}

func buildCertificatePayloads(credentials *tls.Certificate) []payloadBody {
	return common.Map(credentials.Certificate, func(certificateData []byte) payloadBody {
		return &certificatePayload{encoding: certificateEncodingX509Signature, certificateData: certificateData}
	})
}

func buildCertificateRequestPayload(trust *certificateTrust) *certificateRequestPayload {
	hashes := make([]byte, 0, len(trust.authorities)*sha1.Size)
	seenHashes := make(map[[sha1.Size]byte]struct{}, len(trust.authorities))
	for _, authority := range trust.authorities {
		hash := sha1.Sum(authority.RawSubjectPublicKeyInfo)
		if _, loaded := seenHashes[hash]; loaded {
			continue
		}
		seenHashes[hash] = struct{}{}
		hashes = append(hashes, hash[:]...)
	}
	return &certificateRequestPayload{
		encoding:                 certificateEncodingX509Signature,
		certificationAuthorities: hashes,
	}
}

func buildSignatureHashAlgorithmsNotification() *notifyPayload {
	algorithms := []signatureHashAlgorithm{
		signatureHashAlgorithmSHA256,
		signatureHashAlgorithmSHA384,
		signatureHashAlgorithmSHA512,
		signatureHashAlgorithmIdentity,
	}
	data := make([]byte, 0, len(algorithms)*2)
	for _, algorithm := range algorithms {
		data = binary.BigEndian.AppendUint16(data, uint16(algorithm))
	}
	return &notifyPayload{
		protocolID:       protocolIDNone,
		notificationType: notificationTypeSignatureHashAlgorithms,
		data:             data,
	}
}

func parseSignatureHashAlgorithms(data []byte) []signatureHashAlgorithm {
	algorithms := make([]signatureHashAlgorithm, 0, len(data)/2)
	for ; len(data) >= 2; data = data[2:] {
		algorithms = append(algorithms, signatureHashAlgorithm(binary.BigEndian.Uint16(data)))
	}
	return algorithms
}

func signCertificateAuthentication(
	credentials *tls.Certificate,
	signedOctets []byte,
	peerSignatureHashes []signatureHashAlgorithm,
	rsaPadding rsaSignaturePadding,
) (*authenticationPayload, error) {
	signer := credentials.PrivateKey.(crypto.Signer)
	scheme, loaded := selectSignatureScheme(signer.Public(), peerSignatureHashes, rsaPadding)
	if !loaded {
		if _, isRSA := signer.Public().(*rsa.PublicKey); isRSA {
			digest := sha1.Sum(signedOctets)
			signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA1)
			if err != nil {
				return nil, E.Cause(err, "sign IKE certificate authentication")
			}
			return &authenticationPayload{method: authenticationMethodRSADigitalSignature, authenticationData: signature}, nil
		}
		publicKey, isECDSA := signer.Public().(*ecdsa.PublicKey)
		if !isECDSA {
			return nil, E.New("legacy certificate authentication is only defined for RSA and ECDSA; Ed25519 requires RFC 7427")
		}
		curve, err := findECDSACurve(publicKey.Curve)
		if err != nil {
			return nil, err
		}
		hasher := curve.hash.New()
		hasher.Write(signedOctets)
		encodedSignature, err := signer.Sign(rand.Reader, hasher.Sum(nil), curve.hash)
		if err != nil {
			return nil, E.Cause(err, "sign IKE certificate authentication")
		}
		var parsedSignature struct {
			R, S *big.Int
		}
		_, err = asn1.Unmarshal(encodedSignature, &parsedSignature)
		if err != nil {
			return nil, E.Cause(err, "parse ECDSA signature")
		}
		signature := make([]byte, 2*curve.componentLength)
		parsedSignature.R.FillBytes(signature[:curve.componentLength])
		parsedSignature.S.FillBytes(signature[curve.componentLength:])
		return &authenticationPayload{method: curve.legacyMethod, authenticationData: signature}, nil
	}
	signedData := signedOctets
	var signerOptions crypto.SignerOpts = crypto.Hash(0)
	if scheme.hash != 0 {
		hasher := scheme.hash.New()
		hasher.Write(signedOctets)
		signedData = hasher.Sum(nil)
		signerOptions = scheme.hash
		if scheme.rsaPadding == rsaSignaturePaddingPSS {
			signerOptions = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: scheme.hash}
		}
	}
	signature, err := signer.Sign(rand.Reader, signedData, signerOptions)
	if err != nil {
		return nil, E.Cause(err, "sign IKE certificate authentication")
	}
	identifier := scheme.marshalAlgorithmIdentifier()
	authenticationData := make([]byte, 0, 1+len(identifier)+len(signature))
	authenticationData = append(authenticationData, byte(len(identifier)))
	authenticationData = append(authenticationData, identifier...)
	authenticationData = append(authenticationData, signature...)
	return &authenticationPayload{
		method:             authenticationMethodGenericDigitalSignature,
		authenticationData: authenticationData,
	}, nil
}

func verifyCertificateAuthentication(certificate *x509.Certificate, signedOctets []byte, authentication *authenticationPayload) (*signatureScheme, error) {
	switch authentication.method {
	case authenticationMethodGenericDigitalSignature:
		authenticationData := authentication.authenticationData
		if len(authenticationData) == 0 || int(authenticationData[0]) >= len(authenticationData) {
			return nil, E.New("truncated generic digital signature authentication data")
		}
		identifierEnd := 1 + int(authenticationData[0])
		scheme, err := parseSignatureAlgorithmIdentifier(authenticationData[1:identifierEnd])
		if err != nil {
			return nil, err
		}
		err = verifySignature(certificate.PublicKey, scheme, signedOctets, authenticationData[identifierEnd:])
		if err != nil {
			return nil, E.Cause(err, "verify certificate authentication signature")
		}
		return &scheme, nil
	case authenticationMethodRSADigitalSignature:
		publicKey, isRSA := certificate.PublicKey.(*rsa.PublicKey)
		if !isRSA {
			return nil, E.New("legacy RSA authentication used with a non-RSA certificate")
		}
		var err error
		for _, hash := range []crypto.Hash{crypto.SHA1, crypto.SHA256, crypto.SHA384, crypto.SHA512} {
			hasher := hash.New()
			hasher.Write(signedOctets)
			err = rsa.VerifyPKCS1v15(publicKey, hash, hasher.Sum(nil), authentication.authenticationData)
			if err == nil {
				return nil, nil
			}
		}
		return nil, E.Cause(err, "verify legacy RSA certificate authentication signature")
	}
	curve := common.Find(ecdsaCurves, func(candidate ecdsaCurve) bool {
		return candidate.legacyMethod == authentication.method
	})
	if curve.curve == nil {
		return nil, E.New("unsupported certificate authentication method: ", uint8(authentication.method))
	}
	publicKey, isECDSA := certificate.PublicKey.(*ecdsa.PublicKey)
	if !isECDSA {
		return nil, E.New("legacy ECDSA authentication used with a non-ECDSA certificate")
	}
	signature := authentication.authenticationData
	componentLength := len(signature) / 2
	hasher := curve.hash.New()
	hasher.Write(signedOctets)
	signatureR := new(big.Int).SetBytes(signature[:componentLength])
	signatureS := new(big.Int).SetBytes(signature[componentLength:])
	if !ecdsa.Verify(publicKey, hasher.Sum(nil), signatureR, signatureS) {
		return nil, E.New("invalid legacy ECDSA certificate authentication signature")
	}
	return nil, nil
}

func verifySignature(publicKey any, scheme signatureScheme, signedOctets []byte, signature []byte) error {
	var digest []byte
	if scheme.hash != 0 {
		hasher := scheme.hash.New()
		hasher.Write(signedOctets)
		digest = hasher.Sum(nil)
	}
	switch scheme.publicKey {
	case x509.RSA:
		rsaPublicKey, isRSA := publicKey.(*rsa.PublicKey)
		if !isRSA {
			return E.New("RSA signature used with a non-RSA certificate")
		}
		if scheme.rsaPadding == rsaSignaturePaddingPSS {
			return rsa.VerifyPSS(rsaPublicKey, scheme.hash, digest, signature, &rsa.PSSOptions{SaltLength: scheme.pssSaltLength, Hash: scheme.hash})
		}
		return rsa.VerifyPKCS1v15(rsaPublicKey, scheme.hash, digest, signature)
	case x509.ECDSA:
		ecdsaPublicKey, isECDSA := publicKey.(*ecdsa.PublicKey)
		if !isECDSA {
			return E.New("ECDSA signature used with a non-ECDSA certificate")
		}
		if !ecdsa.VerifyASN1(ecdsaPublicKey, digest, signature) {
			return E.New("invalid ECDSA signature")
		}
		return nil
	default:
		ed25519PublicKey, isEd25519 := publicKey.(ed25519.PublicKey)
		if !isEd25519 {
			return E.New("Ed25519 signature used with a non-Ed25519 certificate")
		}
		if !ed25519.Verify(ed25519PublicKey, signedOctets, signature) {
			return E.New("invalid Ed25519 signature")
		}
		return nil
	}
}

func selectSignatureScheme(publicKey any, peerSignatureHashes []signatureHashAlgorithm, rsaPadding rsaSignaturePadding) (signatureScheme, bool) {
	var publicKeyAlgorithm x509.PublicKeyAlgorithm
	var preferredHashes []signatureHashAlgorithm
	switch typedKey := publicKey.(type) {
	case *rsa.PublicKey:
		publicKeyAlgorithm = x509.RSA
		preferredHashes = []signatureHashAlgorithm{signatureHashAlgorithmSHA256, signatureHashAlgorithmSHA384, signatureHashAlgorithmSHA512}
	case *ecdsa.PublicKey:
		curve, _ := findECDSACurve(typedKey.Curve)
		publicKeyAlgorithm = x509.ECDSA
		preferredHashes = []signatureHashAlgorithm{curve.hashID, signatureHashAlgorithmSHA256, signatureHashAlgorithmSHA384, signatureHashAlgorithmSHA512}
	case ed25519.PublicKey:
		publicKeyAlgorithm = x509.Ed25519
		preferredHashes = []signatureHashAlgorithm{signatureHashAlgorithmIdentity}
	}
	for _, hashID := range preferredHashes {
		if !slices.Contains(peerSignatureHashes, hashID) {
			continue
		}
		schemeIndex := slices.IndexFunc(signatureSchemes, func(scheme signatureScheme) bool {
			return scheme.publicKey == publicKeyAlgorithm && scheme.hashID == hashID && scheme.rsaPadding == rsaPadding
		})
		if schemeIndex != -1 {
			return signatureSchemes[schemeIndex], true
		}
	}
	return signatureScheme{}, false
}

func verifyPeerCertificate(payloads []*certificatePayload, trust *certificateTrust, serverName string, timeFunc func() time.Time) (*x509.Certificate, error) {
	var certificates []*x509.Certificate
	for _, payload := range payloads {
		if payload.encoding != certificateEncodingX509Signature {
			continue
		}
		certificate, err := x509.ParseCertificate(payload.certificateData)
		if err != nil {
			if len(certificates) == 0 {
				return nil, E.Cause(err, "parse peer certificate")
			}
			continue
		}
		certificates = append(certificates, certificate)
	}
	if len(certificates) == 0 {
		return nil, E.New("missing peer certificate")
	}
	err := verifyCertificateChain(certificates, trust, serverName, timeFunc)
	if err != nil {
		return nil, E.Cause(err, "verify peer certificate chain")
	}
	return certificates[0], nil
}

func verifyCertificateChain(certificates []*x509.Certificate, trust *certificateTrust, serverName string, timeFunc func() time.Time) error {
	intermediates := x509.NewCertPool()
	for _, certificate := range certificates[1:] {
		intermediates.AddCert(certificate)
	}
	verifyOptions := x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         trust.roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if timeFunc != nil {
		verifyOptions.CurrentTime = timeFunc()
	}
	_, err := certificates[0].Verify(verifyOptions)
	return err
}

func verifyCertificateIdentity(certificate *x509.Certificate, identity *identificationPayload) error {
	switch identity.identificationType {
	case identificationTypeFQDN:
		err := certificate.VerifyHostname(string(identity.data))
		if err != nil {
			return E.Cause(err, "match IKE FQDN identity to certificate")
		}
		return nil
	case identificationTypeIPv4Address, identificationTypeIPv6Address:
		address, _ := netip.AddrFromSlice(identity.data)
		err := certificate.VerifyHostname(address.Unmap().String())
		if err != nil {
			return E.Cause(err, "match IKE IP address identity to certificate")
		}
		return nil
	case identificationTypeRFC822:
		if slices.ContainsFunc(certificate.EmailAddresses, func(emailAddress string) bool {
			return strings.EqualFold(emailAddress, string(identity.data))
		}) {
			return nil
		}
		return E.New("IKE RFC822 identity does not match a certificate subject alternative name")
	case identificationTypeASN1DN:
		if !equalDistinguishedNames(certificate.RawSubject, identity.data) {
			return E.New("IKE ASN.1 DN identity does not match the certificate subject")
		}
		return nil
	default:
		return E.New("IKE identity type ", uint8(identity.identificationType), " cannot identify an X.509 certificate")
	}
}
