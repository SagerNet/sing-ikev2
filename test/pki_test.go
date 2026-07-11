package test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"
)

type strongSwanTestKeyType uint8

const (
	strongSwanTestKeyTypeRSA strongSwanTestKeyType = iota
	strongSwanTestKeyTypeECDSA
	strongSwanTestKeyTypeEd25519
)

type strongSwanTestKeySpec struct {
	keyType strongSwanTestKeyType
	curve   elliptic.Curve
}

type strongSwanTestPKISpec struct {
	authority       strongSwanTestKeySpec
	server          strongSwanTestKeySpec
	client          strongSwanTestKeySpec
	ipsecIKEOnlyEKU bool
}

type strongSwanTestPKI struct {
	rootCertificatePEM         []byte
	intermediateCertificatePEM []byte
	serverCertificatePEM       []byte
	serverCertificateChainPEM  []byte
	serverPrivateKeyPEM        []byte
	clientCertificatePEM       []byte
	clientPrivateKeyPEM        []byte
}

var (
	strongSwanTestIPsecIKEUsage = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 17}
	strongSwanTestPKIAccess     sync.Mutex
	strongSwanTestPKICache      = make(map[strongSwanTestPKISpec]strongSwanTestPKI)
)

func generateStrongSwanTestPKI(t *testing.T, spec strongSwanTestPKISpec) strongSwanTestPKI {
	t.Helper()
	strongSwanTestPKIAccess.Lock()
	defer strongSwanTestPKIAccess.Unlock()
	cachedPKI, loaded := strongSwanTestPKICache[spec]
	if loaded {
		return cachedPKI
	}
	rootKey := generateStrongSwanTestKey(t, spec.authority, "root CA")
	intermediateKey := generateStrongSwanTestKey(t, spec.authority, "intermediate CA")
	serverKey := generateStrongSwanTestKey(t, spec.server, "server")
	clientKey := generateStrongSwanTestKey(t, spec.client, "client")
	validFrom := time.Now().UTC().Add(-time.Hour)
	validUntil := validFrom.Add(48 * time.Hour)
	rootTemplate := &x509.Certificate{
		SerialNumber:          generateStrongSwanTestSerial(t, "root CA"),
		Subject:               pkix.Name{CommonName: "sing-ikev2 test root CA"},
		NotBefore:             validFrom,
		NotAfter:              validUntil,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("create test root CA certificate: %v", err)
	}
	rootCertificate, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse test root CA certificate: %v", err)
	}
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          generateStrongSwanTestSerial(t, "intermediate CA"),
		Subject:               pkix.Name{CommonName: "sing-ikev2 test intermediate CA"},
		NotBefore:             validFrom,
		NotAfter:              validUntil,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	intermediateDER, err := x509.CreateCertificate(rand.Reader, intermediateTemplate, rootCertificate, intermediateKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("create test intermediate CA certificate: %v", err)
	}
	intermediateCertificate, err := x509.ParseCertificate(intermediateDER)
	if err != nil {
		t.Fatalf("parse test intermediate CA certificate: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: generateStrongSwanTestSerial(t, "server"),
		Subject:      pkix.Name{CommonName: "server.test"},
		DNSNames:     []string{"server.test"},
		NotBefore:    validFrom,
		NotAfter:     validUntil,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if spec.ipsecIKEOnlyEKU {
		serverTemplate.ExtKeyUsage = nil
		serverTemplate.UnknownExtKeyUsage = []asn1.ObjectIdentifier{strongSwanTestIPsecIKEUsage}
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, intermediateCertificate, serverKey.Public(), intermediateKey)
	if err != nil {
		t.Fatalf("create test server certificate: %v", err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: generateStrongSwanTestSerial(t, "client"),
		Subject:      pkix.Name{CommonName: "client.test"},
		DNSNames:     []string{"client.test"},
		NotBefore:    validFrom,
		NotAfter:     validUntil,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if spec.ipsecIKEOnlyEKU {
		clientTemplate.ExtKeyUsage = nil
		clientTemplate.UnknownExtKeyUsage = []asn1.ObjectIdentifier{strongSwanTestIPsecIKEUsage}
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, intermediateCertificate, clientKey.Public(), intermediateKey)
	if err != nil {
		t.Fatalf("create test client certificate: %v", err)
	}
	rootCertificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	intermediateCertificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediateDER})
	serverCertificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	clientCertificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	serverCertificateChainPEM := append(append([]byte(nil), serverCertificatePEM...), intermediateCertificatePEM...)
	testPKI := strongSwanTestPKI{
		rootCertificatePEM:         rootCertificatePEM,
		intermediateCertificatePEM: intermediateCertificatePEM,
		serverCertificatePEM:       serverCertificatePEM,
		serverCertificateChainPEM:  serverCertificateChainPEM,
		serverPrivateKeyPEM:        encodeStrongSwanTestPrivateKey(t, serverKey, "server"),
		clientCertificatePEM:       clientCertificatePEM,
		clientPrivateKeyPEM:        encodeStrongSwanTestPrivateKey(t, clientKey, "client"),
	}
	strongSwanTestPKICache[spec] = testPKI
	return testPKI
}

func generateStrongSwanTestKey(t *testing.T, spec strongSwanTestKeySpec, role string) crypto.Signer {
	t.Helper()
	switch spec.keyType {
	case strongSwanTestKeyTypeRSA:
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate test RSA %s key: %v", role, err)
		}
		return privateKey
	case strongSwanTestKeyTypeECDSA:
		if spec.curve == nil {
			t.Fatalf("missing ECDSA curve for the test %s key", role)
		}
		privateKey, err := ecdsa.GenerateKey(spec.curve, rand.Reader)
		if err != nil {
			t.Fatalf("generate test ECDSA %s key: %v", role, err)
		}
		return privateKey
	case strongSwanTestKeyTypeEd25519:
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate test Ed25519 %s key: %v", role, err)
		}
		return privateKey
	default:
		t.Fatalf("unsupported test %s key type: %d", role, spec.keyType)
		return nil
	}
}

func generateStrongSwanTestSerial(t *testing.T, role string) *big.Int {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate test %s serial: %v", role, err)
	}
	return serial
}

func encodeStrongSwanTestPrivateKey(t *testing.T, privateKey crypto.Signer, role string) []byte {
	t.Helper()
	rsaPrivateKey, usesRSA := privateKey.(*rsa.PrivateKey)
	if usesRSA {
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaPrivateKey)})
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal test %s key: %v", role, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
}
