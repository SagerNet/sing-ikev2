package test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/netip"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

const (
	strongSwanEAPUsername      = "interop-user"
	strongSwanEAPPassword      = "sing-ikev2-eap-password"
	strongSwanEAPWrongPassword = "sing-ikev2-wrong-password"
)

func TestStrongSwanCertificateRSAPSSClientToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	testCases := []struct {
		name                 string
		clientAddress        netip.Addr
		serverAddress        netip.Addr
		explicitTrailerField bool
	}{
		{
			name:          "omitted-trailer-field",
			clientAddress: netip.MustParseAddr("10.88.0.2"),
			serverAddress: netip.MustParseAddr("10.88.0.1"),
		},
		{
			name:                 "explicit-trailer-field",
			clientAddress:        netip.MustParseAddr("10.89.0.2"),
			serverAddress:        netip.MustParseAddr("10.89.0.1"),
			explicitTrailerField: true,
		},
	}
	for testCaseIndex := range testCases {
		testCase := testCases[testCaseIndex]
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			strongSwanClient := exerciseStrongSwanAuthenticatedTunnel(t,
				ikev2.ServerOptions{
					Certificate:    testPKI.serverCertificateChainPEM,
					Key:            testPKI.serverPrivateKeyPEM,
					Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
				},
				strongSwanContainerOptions{
					NameSuffix:   "certificate-rsa-pss-client",
					TemplateName: "certificate-client.conf.tmpl",
					TemplateData: strongSwanTemplateData{
						RemoteAddress:         "host.docker.internal",
						RemoteTrafficSelector: testCase.serverAddress.String() + "/32",
					},
					RSAPSS:             true,
					RSAPSSTrailerField: testCase.explicitTrailerField,
					PKI:                &testPKI,
				},
				testCase.clientAddress,
				testCase.serverAddress,
			)
			strongSwanClient.assertRSAPSSCertificateAuthentication(
				t,
				testCase.explicitTrailerField,
				"RSA_EMSA_PSS_SHA2_256_SALT_32",
			)
		})
	}
}

func TestStrongSwanCertificateRSAPSSClientToECDSAServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{
		server: strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeECDSA, curve: elliptic.P384()},
	})
	clientAddress := netip.MustParseAddr("10.90.0.2")
	serverAddress := netip.MustParseAddr("10.90.0.1")
	strongSwanClient := exerciseStrongSwanAuthenticatedTunnel(t,
		ikev2.ServerOptions{
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		strongSwanContainerOptions{
			NameSuffix:   "certificate-rsa-pss-client-ecdsa-server",
			TemplateName: "certificate-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
			},
			RSAPSS: true,
			PKI:    &testPKI,
		},
		clientAddress,
		serverAddress,
	)
	strongSwanClient.assertRSAPSSCertificateAuthentication(t, false, "ECDSA_WITH_SHA384_DER")
}

func TestStrongSwanIPsecIKECertificateClientToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{ipsecIKEOnlyEKU: true})
	clientAddress := netip.MustParseAddr("10.92.0.2")
	serverAddress := netip.MustParseAddr("10.92.0.1")
	exerciseStrongSwanAuthenticatedTunnel(t,
		ikev2.ServerOptions{
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		strongSwanContainerOptions{
			NameSuffix:   "ipsec-ike-certificate-client",
			TemplateName: "certificate-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
			},
			PKI: &testPKI,
		},
		clientAddress,
		serverAddress,
	)
}

func TestStrongSwanCertificateLegacyRSAClientToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParseAddr("10.91.0.2")
	serverAddress := netip.MustParseAddr("10.91.0.1")
	strongSwanClient := exerciseStrongSwanAuthenticatedTunnel(t,
		ikev2.ServerOptions{
			Certificate:    testPKI.serverCertificateChainPEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: testPKI.rootCertificatePEM},
		},
		strongSwanContainerOptions{
			NameSuffix:   "certificate-legacy-rsa-client",
			TemplateName: "certificate-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
			},
			LegacySignature: true,
			PKI:             &testPKI,
		},
		clientAddress,
		serverAddress,
	)
	strongSwanClient.waitForDaemonLogEntries(t,
		"authentication of 'client.test' (myself) with RSA signature successful",
		"authentication of 'server.test' with RSA signature successful",
	)
}

func TestStrongSwanEAPMSCHAPv2WrongPasswordRejected(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	serverContext, cancelServer := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancelServer)
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:          serverContext,
		LocalID:          "server.test",
		Certificate:      testPKI.serverCertificatePEM,
		Key:              testPKI.serverPrivateKeyPEM,
		Authentication:   ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: strongSwanEAPUsername, Password: strongSwanEAPPassword}}},
		AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.84.0.2/32")},
		Routes:           []netip.Prefix{netip.MustParsePrefix("10.84.0.1/32")},
		Logger:           newTestLogger(t, "server"),
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create EAP IKEv2 server: %v", err)
	}
	t.Cleanup(func() {
		closeErr := server.Close()
		if closeErr != nil {
			t.Errorf("close EAP IKEv2 server: %v", closeErr)
		}
	})
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start EAP IKEv2 server: %v", err)
	}
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "eap-wrong-password",
		TemplateName: "eap-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: "10.84.0.1/32",
			EAPUsername:           strongSwanEAPUsername,
			EAPPassword:           strongSwanEAPWrongPassword,
		},
		PKI: &testPKI,
	})
	failureOutput := strongSwanClient.initiateExpectFailure(t)
	if !strings.Contains(failureOutput, "EAP-MS-CHAPv2 failed with error ERROR_AUTHENTICATION_FAILURE") {
		t.Fatalf("strongSwan did not observe an EAP-MSCHAPv2 authentication failure:\n%s", failureOutput)
	}
	strongSwanClient.assertNoKernelChild(t)
	capturePath := strongSwanClient.stopCapture(t)
	captureStats, err := readOuterCapture(capturePath)
	if err != nil {
		t.Fatalf("read rejected EAP packet capture: %v", err)
	}
	if captureStats.udp500Packets == 0 || captureStats.ike4500Packets == 0 {
		t.Fatalf("rejected EAP authentication did not traverse IKE and NAT-T: %+v\n%s", captureStats, strongSwanClient.captureDiagnostics())
	}
	if captureStats.esp4500Packets != 0 || captureStats.rawESPPackets != 0 {
		t.Fatalf("rejected EAP authentication emitted ESP traffic: %+v", captureStats)
	}
	strongSwanClient.assertSignatureHashAlgorithms(t, captureStats)
	leaseProofClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "eap-lease-proof",
		TemplateName: "eap-client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         "host.docker.internal",
			RemoteTrafficSelector: "10.84.0.1/32",
			EAPUsername:           strongSwanEAPUsername,
			EAPPassword:           strongSwanEAPPassword,
		},
		PKI: &testPKI,
	})
	leaseProofClient.initiate(t)
}

func exerciseStrongSwanAuthenticatedTunnel(
	t *testing.T,
	serverOptions ikev2.ServerOptions,
	containerOptions strongSwanContainerOptions,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
) *strongSwanContainer {
	t.Helper()
	serverContext, cancelServer := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancelServer)
	serverOptions.Context = serverContext
	if serverOptions.LocalID == "" {
		serverOptions.LocalID = "server.test"
	}
	serverOptions.AddressPools = []netip.Prefix{netip.PrefixFrom(clientAddress, 32)}
	serverOptions.Routes = []netip.Prefix{netip.PrefixFrom(serverAddress, 32)}
	serverOptions.Logger = newTestLogger(t, "server")
	serverOptions.NewOutboundQueue = newTestOutboundQueue
	transport := listenServerTransport(t)
	server, err := ikev2.NewServer(serverOptions)
	if err != nil {
		t.Fatalf("create authenticated IKEv2 server: %v", err)
	}
	t.Cleanup(func() {
		closeErr := server.Close()
		if closeErr != nil {
			t.Errorf("close authenticated IKEv2 server: %v", closeErr)
		}
	})
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start authenticated IKEv2 server: %v", err)
	}
	strongSwanClient := startStrongSwanContainer(t, containerOptions)
	strongSwanClient.initiate(t)
	clientPing := strongSwanClient.startPing(t, clientAddress.String(), serverAddress.String())
	readContext, cancelRead := context.WithTimeout(serverContext, 15*time.Second)
	dataPacket, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read strongSwan inner echo request: %v", err)
	}
	request, _, _, err := parseICMPEchoPacket(dataPacket)
	if err != nil {
		t.Fatalf("parse strongSwan inner echo request: %v", err)
	}
	if request.reply || request.sourceAddress != clientAddress || request.destinationAddress != serverAddress {
		t.Fatalf("unexpected strongSwan inner echo request: %+v", request)
	}
	reply := buildICMPEchoReply(t, dataPacket)
	err = writeServerDataPacket(server, reply)
	if err != nil {
		t.Fatalf("write strongSwan inner echo reply: %v", err)
	}
	clientPing.wait(t)
	serverRequest := buildICMPEchoRequest(t,
		serverAddress,
		clientAddress,
		0x4d31,
		1,
		[]byte("sing-ikev2-strongswan-server-request"),
	)
	err = writeServerDataPacket(server, serverRequest)
	if err != nil {
		t.Fatalf("write server-initiated inner echo request: %v", err)
	}
	readContext, cancelRead = context.WithTimeout(serverContext, 15*time.Second)
	serverReply, err := readServerDataPacket(readContext, server)
	cancelRead()
	if err != nil {
		t.Fatalf("read server-initiated inner echo reply: %v", err)
	}
	err = validateICMPEchoReply(serverRequest, serverReply)
	if err != nil {
		t.Fatalf("validate server-initiated inner echo reply: %v", err)
	}
	captureStats := strongSwanClient.assertNATTOnly(t)
	if containerOptions.LegacySignature {
		if captureStats.initiatorSignatureHashIKESAInitPackets != 0 {
			t.Fatalf("strongSwan sent SIGNATURE_HASH_ALGORITHMS with signature authentication disabled: %+v", captureStats)
		}
	} else {
		strongSwanClient.assertSignatureHashAlgorithms(t, captureStats)
	}
	return strongSwanClient
}

func TestEmailCertificateIdentity(t *testing.T) {
	t.Parallel()
	rootKey := generateStrongSwanTestKey(t, strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeECDSA, curve: elliptic.P256()}, "email root")
	validFrom := time.Now().UTC().Add(-time.Hour)
	validUntil := validFrom.Add(24 * time.Hour)
	rootTemplate := &x509.Certificate{
		SerialNumber:          generateStrongSwanTestSerial(t, "email root"),
		Subject:               pkix.Name{CommonName: "email test root CA"},
		NotBefore:             validFrom,
		NotAfter:              validUntil,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatalf("create email root CA: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse email root CA: %v", err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: generateStrongSwanTestSerial(t, "email server"),
		DNSNames:     []string{"server.test"},
		NotBefore:    validFrom,
		NotAfter:     validUntil,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, rootCert, &serverKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber:   generateStrongSwanTestSerial(t, "email client"),
		EmailAddresses: []string{"client@example.test"},
		NotBefore:      validFrom,
		NotAfter:       validUntil,
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, rootCert, &clientKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create SAN-only email client cert: %v", err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	serverCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	serverKeyPEM := encodeStrongSwanTestPrivateKey(t, serverKey, "email server")
	clientCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER})
	clientKeyPEM := encodeStrongSwanTestPrivateKey(t, clientKey, "email client")

	for _, eapTLS := range []bool{false, true} {
		name := "Certificate"
		if eapTLS {
			name = "EAPTLS"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.MustParseAddr("10.172.0.2")
			serverAddress := netip.MustParseAddr("10.172.0.1")
			loopback := listenLoopbackServer(t, false)
			serverAuthentication := ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: rootPEM}
			clientAuthentication := ikev2.ClientAuthenticationOptions{
				Certificate: clientCertPEM,
				Key:         clientKeyPEM,
			}
			if eapTLS {
				serverAuthentication = ikev2.ServerAuthenticationOptions{
					EAPTLS: &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: rootPEM},
				}
				clientAuthentication = ikev2.ClientAuthenticationOptions{
					EAPTLS: &ikev2.ClientEAPTLSOptions{
						Identity:    "client@example.test",
						Certificate: clientCertPEM,
						Key:         clientKeyPEM,
					},
				}
			}
			server, err := ikev2.NewServer(ikev2.ServerOptions{
				Context:          ctx,
				Logger:           newTestLogger(t, "server"),
				Certificate:      serverCertPEM,
				Key:              serverKeyPEM,
				Authentication:   serverAuthentication,
				AddressPools:     []netip.Prefix{netip.PrefixFrom(clientAddress, 32)},
				Routes:           []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
				NewOutboundQueue: newTestOutboundQueue,
			})
			if err != nil {
				t.Fatalf("create server: %v", err)
			}
			t.Cleanup(func() { _ = server.Close() })
			err = server.Start(loopback.transport)
			if err != nil {
				t.Fatalf("start server: %v", err)
			}
			configurations := make(chan ikev2.TunnelConfiguration, 1)
			client, err := ikev2.NewClient(ikev2.ClientOptions{
				Context:               ctx,
				Logger:                newTestLogger(t, "client"),
				Server:                loopback.address,
				NATTraversalPort:      loopback.natTraversalPort,
				RemoteID:              "server.test",
				CertificateAuthority:  rootPEM,
				Authentication:        clientAuthentication,
				OnTunnelConfiguration: recordTunnelConfigurations(configurations),
			})
			if err != nil {
				t.Fatalf("create client: %v", err)
			}
			t.Cleanup(func() { _ = client.Close() })
			err = client.Start()
			if err != nil {
				t.Fatalf("start client: %v", err)
			}
			waitForTunnelConfiguration(t, client, configurations, 10*time.Second)
			exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
		})
	}
}
