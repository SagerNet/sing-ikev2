package ikev2

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const maxIKECertificateChainLength = 8

var (
	oidExtKeyUsageIPSecIKE        = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 17}
	oidExtKeyUsageIKEIntermediate = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 8, 2, 2}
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
	algorithm   x509.SignatureAlgorithm
	publicKey   x509.PublicKeyAlgorithm
	rsaPadding  rsaSignaturePadding
	hash        crypto.Hash
	hashID      signatureHashAlgorithm
	identifiers []string
}

var signatureSchemes = []signatureScheme{
	{
		algorithm:   x509.SHA256WithRSA,
		publicKey:   x509.RSA,
		hash:        crypto.SHA256,
		hashID:      signatureHashAlgorithmSHA256,
		identifiers: []string{"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"},
	},
	{
		algorithm:   x509.SHA384WithRSA,
		publicKey:   x509.RSA,
		hash:        crypto.SHA384,
		hashID:      signatureHashAlgorithmSHA384,
		identifiers: []string{"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c\x05\x00"},
	},
	{
		algorithm:   x509.SHA512WithRSA,
		publicKey:   x509.RSA,
		hash:        crypto.SHA512,
		hashID:      signatureHashAlgorithmSHA512,
		identifiers: []string{"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d\x05\x00"},
	},
	{
		algorithm:  x509.SHA256WithRSAPSS,
		publicKey:  x509.RSA,
		rsaPadding: rsaSignaturePaddingPSS,
		hash:       crypto.SHA256,
		hashID:     signatureHashAlgorithmSHA256,
		identifiers: []string{
			"\x30\x41\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x34\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\xa2\x03\x02\x01\x20",
			"\x30\x46\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x39\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\xa2\x03\x02\x01\x20\xa3\x03\x02\x01\x01",
		},
	},
	{
		algorithm:  x509.SHA384WithRSAPSS,
		publicKey:  x509.RSA,
		rsaPadding: rsaSignaturePaddingPSS,
		hash:       crypto.SHA384,
		hashID:     signatureHashAlgorithmSHA384,
		identifiers: []string{
			"\x30\x41\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x34\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\xa2\x03\x02\x01\x30",
			"\x30\x46\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x39\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\xa2\x03\x02\x01\x30\xa3\x03\x02\x01\x01",
		},
	},
	{
		algorithm:  x509.SHA512WithRSAPSS,
		publicKey:  x509.RSA,
		rsaPadding: rsaSignaturePaddingPSS,
		hash:       crypto.SHA512,
		hashID:     signatureHashAlgorithmSHA512,
		identifiers: []string{
			"\x30\x41\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x34\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\xa2\x03\x02\x01\x40",
			"\x30\x46\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a\x30\x39\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\xa2\x03\x02\x01\x40\xa3\x03\x02\x01\x01",
		},
	},
	{
		algorithm:   x509.ECDSAWithSHA256,
		publicKey:   x509.ECDSA,
		hash:        crypto.SHA256,
		hashID:      signatureHashAlgorithmSHA256,
		identifiers: []string{"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02"},
	},
	{
		algorithm:   x509.ECDSAWithSHA384,
		publicKey:   x509.ECDSA,
		hash:        crypto.SHA384,
		hashID:      signatureHashAlgorithmSHA384,
		identifiers: []string{"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03"},
	},
	{
		algorithm:   x509.ECDSAWithSHA512,
		publicKey:   x509.ECDSA,
		hash:        crypto.SHA512,
		hashID:      signatureHashAlgorithmSHA512,
		identifiers: []string{"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x04"},
	},
	{
		algorithm:   x509.PureEd25519,
		publicKey:   x509.Ed25519,
		hashID:      signatureHashAlgorithmIdentity,
		identifiers: []string{"\x30\x05\x06\x03\x2b\x65\x70"},
	},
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

func loadCertificateCredentials(certificatePEM []byte, keyPEM []byte, usage x509.ExtKeyUsage) (*tls.Certificate, error) {
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		return nil, err
	}
	err = validateCertificatePublicKey(certificate.Leaf.PublicKey)
	if err != nil {
		return nil, err
	}
	if !certificateAllowsSignatures(certificate.Leaf) {
		return nil, E.New("certificate is not valid for digital signatures")
	}
	if !certificateChainPermitsIKE([]*x509.Certificate{certificate.Leaf}, usage) {
		return nil, E.New("certificate extended key usage does not permit IKE authentication")
	}
	return &certificate, nil
}

func loadCertificateTrust(authorityPEM []byte, rootCAs *x509.CertPool) (*certificateTrust, error) {
	if len(authorityPEM) == 0 {
		if rootCAs == nil {
			return nil, nil
		}
		return &certificateTrust{roots: rootCAs}, nil
	}
	trust := &certificateTrust{roots: x509.NewCertPool()}
	remaining := authorityPEM
	for {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		authority, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		trust.roots.AddCert(authority)
		trust.authorities = append(trust.authorities, authority)
	}
	if len(trust.authorities) == 0 {
		return nil, E.New("no certificate found in certificate authority")
	}
	return trust, nil
}

func certificateAllowsSignatures(certificate *x509.Certificate) bool {
	return certificate.KeyUsage == 0 || certificate.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment) != 0
}

func validateCertificatePublicKey(publicKey any) error {
	switch typedKey := publicKey.(type) {
	case *rsa.PublicKey:
		if typedKey.N.BitLen() < 2048 {
			return E.New("RSA certificate key is smaller than 2048 bits")
		}
		return nil
	case *ecdsa.PublicKey:
		_, err := findECDSACurve(typedKey.Curve)
		return err
	case ed25519.PublicKey:
		return nil
	default:
		return E.New("unsupported certificate public key type")
	}
}

func certificatePermitsExtKeyUsage(certificate *x509.Certificate, usage x509.ExtKeyUsage) bool {
	if len(certificate.ExtKeyUsage) == 0 && len(certificate.UnknownExtKeyUsage) == 0 {
		return true
	}
	return slices.ContainsFunc(certificate.ExtKeyUsage, func(candidate x509.ExtKeyUsage) bool {
		return candidate == x509.ExtKeyUsageAny || candidate == usage
	})
}

func certificateChainPermitsIKE(chain []*x509.Certificate, roleUsage x509.ExtKeyUsage) bool {
	if common.All(chain, func(certificate *x509.Certificate) bool {
		return certificatePermitsExtKeyUsage(certificate, roleUsage)
	}) {
		return true
	}
	return slices.ContainsFunc([]asn1.ObjectIdentifier{oidExtKeyUsageIPSecIKE, oidExtKeyUsageIKEIntermediate}, func(usage asn1.ObjectIdentifier) bool {
		return common.All(chain, func(certificate *x509.Certificate) bool {
			return certificatePermitsExtKeyUsage(certificate, x509.ExtKeyUsageAny) || slices.ContainsFunc(certificate.UnknownExtKeyUsage, usage.Equal)
		})
	})
}

func buildCertificateLocalIdentity(certificate *x509.Certificate, configuredIdentity string, kind payloadType) (*identificationPayload, error) {
	var identity *identificationPayload
	var err error
	if configuredIdentity != "" {
		identity, err = buildIdentificationPayload(kind, configuredIdentity, netip.Addr{})
	} else if len(certificate.DNSNames) != 0 {
		identity, err = buildIdentificationPayload(kind, "@"+certificate.DNSNames[0], netip.Addr{})
	} else if len(certificate.IPAddresses) != 0 {
		address, loaded := netip.AddrFromSlice(certificate.IPAddresses[0])
		if !loaded {
			return nil, E.New("local certificate contains an invalid first IP subject alternative name")
		}
		identity, err = buildIdentificationPayload(kind, address.Unmap().String(), netip.Addr{})
	} else if len(certificate.EmailAddresses) != 0 {
		identity, err = buildIdentificationPayload(kind, "@@"+certificate.EmailAddresses[0], netip.Addr{})
	} else {
		if len(certificate.Subject.Names) == 0 || len(certificate.RawSubject) == 0 {
			return nil, E.New("local certificate has no DNS, IP, email, or non-empty subject identity")
		}
		identity = &identificationPayload{
			kind:               kind,
			identificationType: identificationTypeASN1DN,
			data:               append([]byte(nil), certificate.RawSubject...),
		}
		err = validateIdentificationSemantics(identity)
	}
	if err != nil {
		return nil, err
	}
	err = verifyCertificateIdentity(certificate, identity)
	if err != nil {
		return nil, E.Cause(err, "bind local IKE identity to certificate")
	}
	return identity, nil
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

func parseSignatureHashAlgorithmsNotification(payload *notifyPayload) ([]signatureHashAlgorithm, error) {
	if payload.protocolID != protocolIDNone || len(payload.spi) != 0 {
		return nil, E.New("signature hash algorithms notification has a protocol ID or SPI")
	}
	if len(payload.data)%2 != 0 {
		return nil, E.New("signature hash algorithms notification has odd data length")
	}
	algorithms := make([]signatureHashAlgorithm, 0, len(payload.data)/2)
	for dataOffset := 0; dataOffset < len(payload.data); dataOffset += 2 {
		algorithm := signatureHashAlgorithm(binary.BigEndian.Uint16(payload.data[dataOffset : dataOffset+2]))
		switch algorithm {
		case signatureHashAlgorithmSHA256, signatureHashAlgorithmSHA384, signatureHashAlgorithmSHA512, signatureHashAlgorithmIdentity:
		default:
			continue
		}
		if !slices.Contains(algorithms, algorithm) {
			algorithms = append(algorithms, algorithm)
		}
	}
	return algorithms, nil
}

func signCertificateAuthentication(
	credentials *tls.Certificate,
	signedOctets []byte,
	peerSignatureHashes []signatureHashAlgorithm,
	genericSignatureNegotiated bool,
	rsaPadding rsaSignaturePadding,
) (*authenticationPayload, error) {
	signer := credentials.PrivateKey.(crypto.Signer)
	if !genericSignatureNegotiated {
		if _, isRSA := signer.Public().(*rsa.PublicKey); isRSA {
			digest := sha1.Sum(signedOctets)
			signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA1)
			if err != nil {
				return nil, E.Cause(err, "sign IKE certificate authentication")
			}
			return &authenticationPayload{method: authenticationMethodRSADigitalSignature, authenticationData: signature}, nil
		}
		privateKey, isECDSA := signer.(*ecdsa.PrivateKey)
		if !isECDSA {
			return nil, E.New("legacy certificate authentication is only defined for RSA and ECDSA; Ed25519 requires RFC 7427")
		}
		curve, err := findECDSACurve(privateKey.Curve)
		if err != nil {
			return nil, err
		}
		hasher := curve.hash.New()
		hasher.Write(signedOctets)
		signatureR, signatureS, err := ecdsa.Sign(rand.Reader, privateKey, hasher.Sum(nil))
		if err != nil {
			return nil, E.Cause(err, "sign IKE certificate authentication")
		}
		signature := make([]byte, 2*curve.componentLength)
		signatureR.FillBytes(signature[:curve.componentLength])
		signatureS.FillBytes(signature[curve.componentLength:])
		return &authenticationPayload{method: curve.legacyMethod, authenticationData: signature}, nil
	}
	scheme, err := selectSignatureScheme(credentials.Leaf.PublicKey, peerSignatureHashes, rsaPadding)
	if err != nil {
		return nil, err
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
	identifier := scheme.identifiers[0]
	authenticationData := make([]byte, 0, 1+len(identifier)+len(signature))
	authenticationData = append(authenticationData, byte(len(identifier)))
	authenticationData = append(authenticationData, identifier...)
	authenticationData = append(authenticationData, signature...)
	return &authenticationPayload{
		method:             authenticationMethodGenericDigitalSignature,
		authenticationData: authenticationData,
	}, nil
}

func verifyCertificateAuthentication(
	certificate *x509.Certificate,
	signedOctets []byte,
	authentication *authenticationPayload,
	genericSignatureNegotiated bool,
) (*signatureScheme, error) {
	if genericSignatureNegotiated && authentication.method != authenticationMethodGenericDigitalSignature {
		return nil, E.New("peer downgraded from negotiated generic digital signature authentication")
	}
	if authentication.method == authenticationMethodGenericDigitalSignature {
		if !genericSignatureNegotiated {
			return nil, E.New("generic digital signature authentication was not negotiated in both directions")
		}
		authenticationData := authentication.authenticationData
		if len(authenticationData) < 3 || int(authenticationData[0]) == 0 || int(authenticationData[0]) >= len(authenticationData)-1 {
			return nil, E.New("truncated generic digital signature authentication data")
		}
		identifierEnd := 1 + int(authenticationData[0])
		identifier := string(authenticationData[1:identifierEnd])
		schemeIndex := slices.IndexFunc(signatureSchemes, func(scheme signatureScheme) bool {
			return slices.Contains(scheme.identifiers, identifier)
		})
		if schemeIndex == -1 {
			return nil, E.New("unsupported certificate signature AlgorithmIdentifier")
		}
		scheme := &signatureSchemes[schemeIndex]
		err := certificate.CheckSignature(scheme.algorithm, signedOctets, authenticationData[identifierEnd:])
		if err != nil {
			return nil, E.Cause(err, "verify certificate authentication signature")
		}
		return scheme, nil
	}
	switch authentication.method {
	case authenticationMethodRSADigitalSignature:
		publicKey, isRSA := certificate.PublicKey.(*rsa.PublicKey)
		if !isRSA {
			return nil, E.New("legacy RSA authentication used with a non-RSA certificate")
		}
		digest := sha1.Sum(signedOctets)
		err := rsa.VerifyPKCS1v15(publicKey, crypto.SHA1, digest[:], authentication.authenticationData)
		if err != nil {
			return nil, E.Cause(err, "verify legacy RSA certificate authentication signature")
		}
		return nil, nil
	case authenticationMethodECDSASHA256P256, authenticationMethodECDSASHA384P384, authenticationMethodECDSASHA512P521:
	default:
		return nil, E.New("unsupported certificate authentication method: ", uint8(authentication.method))
	}
	publicKey, isECDSA := certificate.PublicKey.(*ecdsa.PublicKey)
	if !isECDSA {
		return nil, E.New("legacy ECDSA authentication used with a non-ECDSA certificate")
	}
	curve, err := findECDSACurve(publicKey.Curve)
	if err != nil {
		return nil, err
	}
	if authentication.method != curve.legacyMethod {
		return nil, E.New("legacy ECDSA authentication method does not match the certificate curve")
	}
	signature := authentication.authenticationData
	if len(signature) != 2*curve.componentLength {
		return nil, E.New("invalid legacy ECDSA signature length: ", len(signature))
	}
	hasher := curve.hash.New()
	hasher.Write(signedOctets)
	signatureR := new(big.Int).SetBytes(signature[:curve.componentLength])
	signatureS := new(big.Int).SetBytes(signature[curve.componentLength:])
	if !ecdsa.Verify(publicKey, hasher.Sum(nil), signatureR, signatureS) {
		return nil, E.New("invalid legacy ECDSA certificate authentication signature")
	}
	return nil, nil
}

func selectSignatureScheme(
	publicKey any,
	peerSignatureHashes []signatureHashAlgorithm,
	rsaPadding rsaSignaturePadding,
) (*signatureScheme, error) {
	var publicKeyAlgorithm x509.PublicKeyAlgorithm
	var preferredHashes []signatureHashAlgorithm
	switch typedKey := publicKey.(type) {
	case *rsa.PublicKey:
		publicKeyAlgorithm = x509.RSA
		preferredHashes = []signatureHashAlgorithm{signatureHashAlgorithmSHA256, signatureHashAlgorithmSHA384, signatureHashAlgorithmSHA512}
	case *ecdsa.PublicKey:
		curve, err := findECDSACurve(typedKey.Curve)
		if err != nil {
			return nil, err
		}
		publicKeyAlgorithm = x509.ECDSA
		preferredHashes = []signatureHashAlgorithm{curve.hashID, signatureHashAlgorithmSHA256, signatureHashAlgorithmSHA384, signatureHashAlgorithmSHA512}
	case ed25519.PublicKey:
		publicKeyAlgorithm = x509.Ed25519
		preferredHashes = []signatureHashAlgorithm{signatureHashAlgorithmIdentity}
	default:
		return nil, E.New("unsupported certificate public key type")
	}
	for _, hashID := range preferredHashes {
		if !slices.Contains(peerSignatureHashes, hashID) {
			continue
		}
		schemeIndex := slices.IndexFunc(signatureSchemes, func(scheme signatureScheme) bool {
			return scheme.publicKey == publicKeyAlgorithm && scheme.hashID == hashID && scheme.rsaPadding == rsaPadding
		})
		if schemeIndex != -1 {
			return &signatureSchemes[schemeIndex], nil
		}
	}
	return nil, E.New("peer offered no supported signature hash for ", publicKeyAlgorithm.String(), " authentication")
}

func verifyPeerCertificate(
	payloads []*certificatePayload,
	trust *certificateTrust,
	identity *identificationPayload,
	serverName string,
	keyUsage x509.ExtKeyUsage,
	timeFunc func() time.Time,
) (*x509.Certificate, error) {
	if len(payloads) == 0 {
		return nil, E.New("missing peer certificate")
	}
	certificates := make([]*x509.Certificate, 0, len(payloads))
	for _, payload := range payloads {
		if payload.encoding != certificateEncodingX509Signature {
			return nil, E.New("unsupported peer certificate encoding: ", uint8(payload.encoding))
		}
		certificate, err := x509.ParseCertificate(payload.certificateData)
		if err != nil {
			return nil, E.Cause(err, "parse peer certificate")
		}
		certificates = append(certificates, certificate)
	}
	leaf := certificates[0]
	if !certificateAllowsSignatures(leaf) {
		return nil, E.New("peer certificate is not valid for digital signatures")
	}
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
	verifiedChains, err := leaf.Verify(verifyOptions)
	if err != nil {
		return nil, E.Cause(err, "verify peer certificate chain")
	}
	verifiedChains = common.Filter(verifiedChains, func(chain []*x509.Certificate) bool {
		return certificateChainPermitsIKE(chain, keyUsage)
	})
	if len(verifiedChains) == 0 {
		return nil, E.New("peer certificate extended key usage does not permit IKE authentication")
	}
	if !certificateChainsUseStrongKeys(verifiedChains) {
		return nil, E.New("peer certificate chain uses a weak or unsupported public key")
	}
	err = verifyCertificateIdentity(leaf, identity)
	if err != nil {
		return nil, err
	}
	return leaf, nil
}

func certificateChainsUseStrongKeys(chains [][]*x509.Certificate) bool {
	return slices.ContainsFunc(chains, func(chain []*x509.Certificate) bool {
		return common.All(chain, func(certificate *x509.Certificate) bool {
			return validateCertificatePublicKey(certificate.PublicKey) == nil
		})
	})
}

func verifyCertificateIdentity(certificate *x509.Certificate, identity *identificationPayload) error {
	err := validateIdentificationSemantics(identity)
	if err != nil {
		return err
	}
	switch identity.identificationType {
	case identificationTypeFQDN:
		err = certificate.VerifyHostname(string(identity.data))
		if err != nil {
			return E.Cause(err, "match IKE FQDN identity to certificate")
		}
		return nil
	case identificationTypeIPv4Address, identificationTypeIPv6Address:
		address, loaded := netip.AddrFromSlice(identity.data)
		if !loaded {
			return E.New("invalid IKE IP address identity")
		}
		err = certificate.VerifyHostname(address.Unmap().String())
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
		if !bytes.Equal(certificate.RawSubject, identity.data) {
			return E.New("IKE ASN.1 DN identity does not match the certificate subject")
		}
		return nil
	case identificationTypeKeyID:
		return E.New("IKE key ID cannot identify an X.509 certificate")
	default:
		return E.New("unsupported certificate IKE identity type: ", uint8(identity.identificationType))
	}
}
