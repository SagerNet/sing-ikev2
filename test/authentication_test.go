package test

import (
	"context"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	loopbackEAPUsername = "loopback-user"
	loopbackEAPPassword = "sing-ikev2-loopback-password"
)

func secondaryTestPKI(t *testing.T) strongSwanTestPKI {
	t.Helper()
	ecdsa := strongSwanTestKeySpec{keyType: strongSwanTestKeyTypeECDSA, curve: elliptic.P256()}
	return generateStrongSwanTestPKI(t, strongSwanTestPKISpec{authority: ecdsa, server: ecdsa, client: ecdsa})
}

func testClientCertificateChain(testPKI strongSwanTestPKI) []byte {
	return certificateChainPEM(testPKI.clientCertificatePEM, testPKI.intermediateCertificatePEM)
}

func TestServerMultipleAuthenticationMethods(t *testing.T) {
	t.Parallel()
	primary := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	secondary := secondaryTestPKI(t)
	serverContext := t.Context()
	serverAddress := netip.MustParseAddr("10.209.0.1")
	loopback := listenLoopbackServer(t, false)
	server := startLoopbackTestServer(t, serverContext, loopbackServerSetup{
		options: ikev2.ServerOptions{
			LocalID:     "server.test",
			Certificate: primary.serverCertificateChainPEM,
			Key:         primary.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{
				PresharedKey:               []byte(loopbackPSK),
				ClientCertificateAuthority: primary.rootCertificatePEM,
				Users:                      []ikev2.User{{Username: loopbackEAPUsername, Password: loopbackEAPPassword}},
				EAPTLS:                     &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: secondary.rootCertificatePEM},
			},
			AddressPools: []netip.Prefix{netip.MustParsePrefix("10.209.0.16/28")},
			Routes:       []netip.Prefix{netip.PrefixFrom(serverAddress, 32)},
		},
		serverAddress: serverAddress,
	}, loopback.transport)
	var echoAccess sync.Mutex
	for index, testCase := range []struct {
		name    string
		options ikev2.ClientOptions
	}{
		{
			name: "PresharedKey",
			options: ikev2.ClientOptions{
				LocalID:        "psk.test",
				RemoteID:       "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
			},
		},
		{
			name: "Certificate",
			options: ikev2.ClientOptions{
				LocalID:              "client.test",
				RemoteID:             "server.test",
				CertificateAuthority: primary.rootCertificatePEM,
				Authentication: ikev2.ClientAuthenticationOptions{
					Certificate: testClientCertificateChain(primary),
					Key:         primary.clientPrivateKeyPEM,
				},
			},
		},
		{
			name: "EAPMSCHAPv2",
			options: ikev2.ClientOptions{
				RemoteID:             "server.test",
				CertificateAuthority: primary.rootCertificatePEM,
				Authentication:       ikev2.ClientAuthenticationOptions{Username: loopbackEAPUsername, Password: loopbackEAPPassword},
			},
		},
		{
			name: "EAPTLS",
			options: ikev2.ClientOptions{
				RemoteID:             "server.test",
				CertificateAuthority: primary.rootCertificatePEM,
				Authentication: ikev2.ClientAuthenticationOptions{EAPTLS: &ikev2.ClientEAPTLSOptions{
					Identity:    "client.test",
					Certificate: testClientCertificateChain(secondary),
					Key:         secondary.clientPrivateKeyPEM,
				}},
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			clientContext := t.Context()
			client, events := newLoopbackTestClient(t, clientContext, loopback, testCase.options)
			configuration := waitForSessionConfiguration(t, client, events, 15*time.Second)
			if len(configuration.Addresses) == 0 {
				t.Fatal("server did not assign an address")
			}
			echoAccess.Lock()
			defer echoAccess.Unlock()
			exchangeTunnelEcho(t, client, server, serverContext, clientContext, configuration.Addresses[0].Addr(), serverAddress, uint16(index+1), make([]byte, 64))
		})
	}
}

func TestServerAuthenticationGating(t *testing.T) {
	t.Parallel()
	primary := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	secondary := secondaryTestPKI(t)
	directPrimaryCertificate := ikev2.ClientOptions{
		LocalID:              "client.test",
		RemoteID:             "server.test",
		CertificateAuthority: primary.rootCertificatePEM,
		Authentication: ikev2.ClientAuthenticationOptions{
			Certificate: testClientCertificateChain(primary),
			Key:         primary.clientPrivateKeyPEM,
		},
	}
	directSecondaryCertificate := directPrimaryCertificate
	directSecondaryCertificate.Authentication = ikev2.ClientAuthenticationOptions{
		Certificate: testClientCertificateChain(secondary),
		Key:         secondary.clientPrivateKeyPEM,
	}
	eapTLSSecondaryCertificate := ikev2.ClientOptions{
		RemoteID:             "server.test",
		CertificateAuthority: primary.rootCertificatePEM,
		Authentication: ikev2.ClientAuthenticationOptions{EAPTLS: &ikev2.ClientEAPTLSOptions{
			Identity:    "client.test",
			Certificate: testClientCertificateChain(secondary),
			Key:         secondary.clientPrivateKeyPEM,
		}},
	}
	for index, testCase := range []struct {
		name           string
		authentication ikev2.ServerAuthenticationOptions
		client         ikev2.ClientOptions
	}{
		{
			name:           "EAPTLSOnlyRejectsCertificate",
			authentication: ikev2.ServerAuthenticationOptions{EAPTLS: &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: primary.rootCertificatePEM}},
			client:         directPrimaryCertificate,
		},
		{
			name: "EAPTLSAuthorityDoesNotAuthorizeCertificate",
			authentication: ikev2.ServerAuthenticationOptions{
				ClientCertificateAuthority: primary.rootCertificatePEM,
				EAPTLS:                     &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: secondary.rootCertificatePEM},
			},
			client: directSecondaryCertificate,
		},
		{
			name: "CertificateAuthorityDoesNotAuthorizeEAPTLS",
			authentication: ikev2.ServerAuthenticationOptions{
				ClientCertificateAuthority: secondary.rootCertificatePEM,
				EAPTLS:                     &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: primary.rootCertificatePEM},
			},
			client: eapTLSSecondaryCertificate,
		},
		{
			name:           "CertificateOnlyRejectsEAPTLS",
			authentication: ikev2.ServerAuthenticationOptions{ClientCertificateAuthority: secondary.rootCertificatePEM},
			client:         eapTLSSecondaryCertificate,
		},
		{
			name:           "UsersOnlyRejectsPresharedKey",
			authentication: ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: loopbackEAPUsername, Password: loopbackEAPPassword}}},
			client: ikev2.ClientOptions{
				LocalID:        "psk.test",
				RemoteID:       "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
			},
		},
		{
			name:           "PresharedKeyOnlyRejectsEAP",
			authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
			client: ikev2.ClientOptions{
				RemoteID:             "server.test",
				CertificateAuthority: primary.rootCertificatePEM,
				Authentication:       ikev2.ClientAuthenticationOptions{Username: loopbackEAPUsername, Password: loopbackEAPPassword},
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			loopback := listenLoopbackServer(t, false)
			startLoopbackTestServer(t, ctx, loopbackServerSetup{
				options: ikev2.ServerOptions{
					LocalID:        "server.test",
					Certificate:    primary.serverCertificateChainPEM,
					Key:            primary.serverPrivateKeyPEM,
					Authentication: testCase.authentication,
				},
				clientAddress: netip.AddrFrom4([4]byte{10, 210, byte(index), 2}),
				serverAddress: netip.AddrFrom4([4]byte{10, 210, byte(index), 1}),
			}, loopback.transport)
			client, _ := newLoopbackTestClient(t, ctx, loopback, testCase.client)
			waitClientFailure(t, client, 15*time.Second)
		})
	}
}

func TestClientEAPTLSInnerOuterSeparation(t *testing.T) {
	t.Parallel()
	primary := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	secondary := secondaryTestPKI(t)
	innerCredentials := func(options ikev2.ClientEAPTLSOptions) *ikev2.ClientEAPTLSOptions {
		options.Certificate = testClientCertificateChain(secondary)
		options.Key = secondary.clientPrivateKeyPEM
		return &options
	}
	for index, testCase := range []struct {
		name     string
		localID  string
		remoteID string
		eapTLS   *ikev2.ClientEAPTLSOptions
		success  bool
	}{
		{
			name:     "OuterIdentityDiffersFromEAPIdentity",
			localID:  "outer@example.test",
			remoteID: "server.test",
			eapTLS:   innerCredentials(ikev2.ClientEAPTLSOptions{Identity: "client.test"}),
			success:  true,
		},
		{
			name:     "EAPIdentityDerivedFromCertificate",
			remoteID: "server.test",
			eapTLS:   innerCredentials(ikev2.ClientEAPTLSOptions{}),
			success:  true,
		},
		{
			name:     "ExplicitInnerAuthority",
			remoteID: "server.test",
			eapTLS:   innerCredentials(ikev2.ClientEAPTLSOptions{CertificateAuthority: primary.rootCertificatePEM, ServerName: "server.test"}),
			success:  true,
		},
		{
			name:     "InnerServerNameWithoutRemoteID",
			remoteID: "",
			eapTLS:   innerCredentials(ikev2.ClientEAPTLSOptions{ServerName: "server.test"}),
			success:  true,
		},
		{
			name:     "UnrelatedInnerAuthority",
			remoteID: "server.test",
			eapTLS:   innerCredentials(ikev2.ClientEAPTLSOptions{CertificateAuthority: secondary.rootCertificatePEM}),
		},
		{
			name:     "InnerServerNameMismatch",
			remoteID: "server.test",
			eapTLS:   innerCredentials(ikev2.ClientEAPTLSOptions{ServerName: "other.test"}),
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.AddrFrom4([4]byte{10, 211, byte(index), 2})
			serverAddress := netip.AddrFrom4([4]byte{10, 211, byte(index), 1})
			loopback := listenLoopbackServer(t, false)
			server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
				options: ikev2.ServerOptions{
					LocalID:     "server.test",
					Certificate: primary.serverCertificateChainPEM,
					Key:         primary.serverPrivateKeyPEM,
					Authentication: ikev2.ServerAuthenticationOptions{
						EAPTLS: &ikev2.ServerEAPTLSOptions{ClientCertificateAuthority: secondary.rootCertificatePEM},
					},
				},
				clientAddress: clientAddress,
				serverAddress: serverAddress,
			}, loopback.transport)
			clientOptions := ikev2.ClientOptions{
				LocalID:              testCase.localID,
				RemoteID:             testCase.remoteID,
				CertificateAuthority: primary.rootCertificatePEM,
				Authentication:       ikev2.ClientAuthenticationOptions{EAPTLS: testCase.eapTLS},
			}
			if testCase.remoteID == "" {
				clientOptions.Server = M.ParseSocksaddrHostPort("server.test", loopback.address.Port)
				clientOptions.LookupAddresses = lookupLoopbackServer("server.test", loopback.address.Addr)
			}
			client, events := newLoopbackTestClient(t, ctx, loopback, clientOptions)
			if !testCase.success {
				waitClientFailure(t, client, 15*time.Second)
				return
			}
			waitForSessionConfiguration(t, client, events, 15*time.Second)
			exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
		})
	}
}

func lookupLoopbackServer(domain string, address netip.Addr) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, requested string) ([]netip.Addr, error) {
		if requested != domain {
			return nil, E.New("unexpected domain: ", requested)
		}
		return []netip.Addr{address}, nil
	}
}

func TestClientServerTrust(t *testing.T) {
	t.Parallel()
	primary := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	customRoots := x509.NewCertPool()
	if !customRoots.AppendCertsFromPEM(primary.rootCertificatePEM) {
		t.Fatal("parse test root CA")
	}
	secondary := secondaryTestPKI(t)
	for index, testCase := range []struct {
		name                 string
		rootCAs              *x509.CertPool
		certificateAuthority []byte
		success              bool
	}{
		{name: "SystemTrustStoreRejectsPrivateCA"},
		{name: "RootCAs", rootCAs: customRoots, success: true},
		{name: "CertificateAuthorityOverridesRootCAs", rootCAs: customRoots, certificateAuthority: secondary.rootCertificatePEM},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.AddrFrom4([4]byte{10, 212, byte(index), 2})
			serverAddress := netip.AddrFrom4([4]byte{10, 212, byte(index), 1})
			loopback := listenLoopbackServer(t, false)
			server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
				options: ikev2.ServerOptions{
					LocalID:        "server.test",
					Certificate:    primary.serverCertificateChainPEM,
					Key:            primary.serverPrivateKeyPEM,
					Authentication: ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: loopbackEAPUsername, Password: loopbackEAPPassword}}},
				},
				clientAddress: clientAddress,
				serverAddress: serverAddress,
			}, loopback.transport)
			client, events := newLoopbackTestClient(t, ctx, loopback, ikev2.ClientOptions{
				RemoteID:             "server.test",
				RootCAs:              testCase.rootCAs,
				CertificateAuthority: testCase.certificateAuthority,
				Authentication:       ikev2.ClientAuthenticationOptions{Username: loopbackEAPUsername, Password: loopbackEAPPassword},
			})
			if !testCase.success {
				waitClientFailure(t, client, 15*time.Second)
				return
			}
			waitForSessionConfiguration(t, client, events, 15*time.Second)
			exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
		})
	}
}

type getCertificateRecorder struct {
	access sync.Mutex
	hellos []getCertificateCall
}

type getCertificateCall struct {
	serverName    string
	localAddress  string
	remoteAddress string
}

func (r *getCertificateRecorder) record(hello *tls.ClientHelloInfo) {
	call := getCertificateCall{serverName: hello.ServerName}
	if hello.Conn != nil {
		if address := hello.Conn.LocalAddr(); address != nil {
			call.localAddress = address.String()
		}
		if address := hello.Conn.RemoteAddr(); address != nil {
			call.remoteAddress = address.String()
		}
	}
	r.access.Lock()
	r.hellos = append(r.hellos, call)
	r.access.Unlock()
}

func (r *getCertificateRecorder) snapshot() []getCertificateCall {
	r.access.Lock()
	defer r.access.Unlock()
	return slices.Clone(r.hellos)
}

func TestServerGetCertificate(t *testing.T) {
	t.Parallel()
	primary := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	certificate := loadTLSCertificate(t, primary.serverCertificateChainPEM, primary.serverPrivateKeyPEM)
	for index, testCase := range []struct {
		name               string
		remoteID           string
		failure            error
		expectedServerName string
	}{
		{name: "RequestedIdentity", remoteID: "server.test", expectedServerName: "server.test"},
		{name: "WithoutRequestedIdentity", expectedServerName: ""},
		{name: "CallbackError", remoteID: "server.test", failure: E.New("certificate unavailable"), expectedServerName: "server.test"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.AddrFrom4([4]byte{10, 213, byte(index), 2})
			serverAddress := netip.AddrFrom4([4]byte{10, 213, byte(index), 1})
			recorder := &getCertificateRecorder{}
			loopback := listenLoopbackServer(t, false)
			server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
				options: ikev2.ServerOptions{
					GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
						recorder.record(hello)
						if testCase.failure != nil {
							return nil, testCase.failure
						}
						return certificate, nil
					},
					Authentication: ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: loopbackEAPUsername, Password: loopbackEAPPassword}}},
				},
				clientAddress: clientAddress,
				serverAddress: serverAddress,
			}, loopback.transport)
			clientOptions := ikev2.ClientOptions{
				RemoteID:             testCase.remoteID,
				CertificateAuthority: primary.rootCertificatePEM,
				Authentication:       ikev2.ClientAuthenticationOptions{Username: loopbackEAPUsername, Password: loopbackEAPPassword},
			}
			if testCase.remoteID == "" {
				clientOptions.Server = M.ParseSocksaddrHostPort("server.test", loopback.address.Port)
				clientOptions.LookupAddresses = lookupLoopbackServer("server.test", loopback.address.Addr)
			}
			client, events := newLoopbackTestClient(t, ctx, loopback, clientOptions)
			if testCase.failure != nil {
				waitClientFailure(t, client, 15*time.Second)
			} else {
				waitForSessionConfiguration(t, client, events, 15*time.Second)
				exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))
			}
			calls := recorder.snapshot()
			if len(calls) == 0 {
				t.Fatal("GetCertificate was not called")
			}
			for _, call := range calls {
				if call.serverName != testCase.expectedServerName {
					t.Fatalf("GetCertificate received server name %q, expected %q", call.serverName, testCase.expectedServerName)
				}
				if call.localAddress == "" || call.remoteAddress == "" {
					t.Fatalf("GetCertificate received a ClientHelloInfo without connection addresses: %+v", call)
				}
			}
		})
	}
}

func TestServerGetCertificateConflictsWithStaticCertificate(t *testing.T) {
	t.Parallel()
	primary := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	certificate := loadTLSCertificate(t, primary.serverCertificateChainPEM, primary.serverPrivateKeyPEM)
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Context:     context.Background(),
		Logger:      newTestLogger(t, "server"),
		LocalID:     "server.test",
		Certificate: primary.serverCertificateChainPEM,
		Key:         primary.serverPrivateKeyPEM,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return certificate, nil
		},
		Authentication:   ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: loopbackEAPUsername, Password: loopbackEAPPassword}}},
		AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.214.0.2/32")},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		return
	}
	t.Cleanup(func() { _ = server.Close() })
	err = server.Start(listenLoopbackServer(t, false).transport)
	if err == nil {
		t.Fatal("a server with both a static certificate and GetCertificate must be rejected")
	}
}

func TestClientVerifiesStrongSwanRSAPSSServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	for index, testCase := range []struct {
		name                 string
		explicitTrailerField bool
	}{
		{name: "OmittedTrailerField"},
		{name: "ExplicitTrailerField", explicitTrailerField: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			clientAddress := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 215, byte(index), 2}), 32)
			serverRoute := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 215, byte(index), 1}), 32)
			strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
				NameSuffix:   "rsa-pss-server",
				TemplateName: "certificate-server.conf.tmpl",
				TemplateData: strongSwanTemplateData{
					LocalTrafficSelector: serverRoute.String(),
					AddressPool:          clientAddress.String(),
				},
				InnerAddress:        serverRoute.String(),
				PublishDynamicPorts: true,
				RSAPSS:              true,
				RSAPSSTrailerField:  testCase.explicitTrailerField,
				PKI:                 &testPKI,
			})
			client, _, clientContext := startClientToStrongSwanCertificateServer(t, strongSwanServer, &testPKI, ikev2.ClientOptions{})
			strongSwanServer.waitForInstalledChild(t)
			exchangeClientEcho(t, client, clientContext, clientAddress.Addr(), serverRoute.Addr(), 1)
			strongSwanServer.waitForDaemonLogEntries(t,
				"authentication of 'server.test' (myself) with RSA_EMSA_PSS_SHA2_256_SALT_32 successful",
				"authentication of 'client.test' with RSA_EMSA_",
			)
		})
	}
}
