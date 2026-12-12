package test

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	transformTypeEncryption  = 1
	transformTypePRF         = 2
	transformTypeIntegrity   = 3
	transformTypeKeyExchange = 4

	encryptionAESCBC           = 12
	encryptionAESGCM16         = 20
	encryptionChaCha20Poly1305 = 28

	prfHMACSHA256 = 5
	prfHMACSHA384 = 6
	prfHMACSHA512 = 7

	integrityHMACSHA384 = 13

	keyExchangeMODP3072   = 15
	keyExchangeMODP4096   = 16
	keyExchangeECP521     = 21
	keyExchangeCurve25519 = 31

	notifyInvalidKEPayload = 17
)

func TestProposalStringsSelectTransforms(t *testing.T) {
	t.Parallel()
	for index, testCase := range []struct {
		name               string
		serverIKEProposals []string
		clientIKEProposals []string
		serverESPProposals []string
		clientESPProposals []string
		expected           []saTransform
		expectInvalidKE    bool
	}{
		{
			name:               "AESGCM256-ECP521",
			serverIKEProposals: []string{"aes128gcm16-prfsha256-curve25519", "aes256gcm16-prfsha384-ecp521"},
			clientIKEProposals: []string{"aes256gcm16-prfsha384-ecp521"},
			serverESPProposals: []string{"aes128gcm16", "aes256gcm16"},
			clientESPProposals: []string{"aes256gcm16"},
			expected: []saTransform{
				{kind: transformTypeEncryption, id: encryptionAESGCM16, keyLength: 256},
				{kind: transformTypePRF, id: prfHMACSHA384},
				{kind: transformTypeKeyExchange, id: keyExchangeECP521},
			},
		},
		{
			name:               "AESCBC256-MODP3072",
			serverIKEProposals: []string{"aes256-sha384-modp3072"},
			clientIKEProposals: []string{"aes256-sha384-modp3072"},
			serverESPProposals: []string{"aes256-sha256"},
			clientESPProposals: []string{"aes256-sha256"},
			expected: []saTransform{
				{kind: transformTypeEncryption, id: encryptionAESCBC, keyLength: 256},
				{kind: transformTypePRF, id: prfHMACSHA384},
				{kind: transformTypeIntegrity, id: integrityHMACSHA384},
				{kind: transformTypeKeyExchange, id: keyExchangeMODP3072},
			},
		},
		{
			name:               "ChaCha20Poly1305-MODP4096",
			serverIKEProposals: []string{"chacha20poly1305-prfsha512-modp4096"},
			clientIKEProposals: []string{"chacha20poly1305-prfsha512-modp4096"},
			serverESPProposals: []string{"chacha20poly1305"},
			clientESPProposals: []string{"chacha20poly1305"},
			expected: []saTransform{
				{kind: transformTypeEncryption, id: encryptionChaCha20Poly1305},
				{kind: transformTypePRF, id: prfHMACSHA512},
				{kind: transformTypeKeyExchange, id: keyExchangeMODP4096},
			},
		},
		{
			name:               "InvalidKEPayloadRetry",
			serverIKEProposals: []string{"aes128gcm16-prfsha256-modp3072"},
			clientIKEProposals: []string{"aes128gcm16-prfsha256-curve25519-modp3072"},
			expected: []saTransform{
				{kind: transformTypeEncryption, id: encryptionAESGCM16, keyLength: 128},
				{kind: transformTypePRF, id: prfHMACSHA256},
				{kind: transformTypeKeyExchange, id: keyExchangeMODP3072},
			},
			expectInvalidKE: true,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			t.Cleanup(cancel)
			clientAddress := netip.AddrFrom4([4]byte{10, 201, byte(index), 2})
			serverAddress := netip.AddrFrom4([4]byte{10, 201, byte(index), 1})
			loopback := listenRecordingLoopbackServer(t, false)
			server := startLoopbackTestServer(t, ctx, loopbackServerSetup{
				options: ikev2.ServerOptions{
					LocalID:        "server.test",
					Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
					IKEProposals:   testCase.serverIKEProposals,
					ESPProposals:   testCase.serverESPProposals,
				},
				clientAddress: clientAddress,
				serverAddress: serverAddress,
			}, loopback.transport)
			client, events := newLoopbackTestClient(t, ctx, loopback.loopbackServer, ikev2.ClientOptions{
				LocalID:        "client.test",
				RemoteID:       "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
				IKEProposals:   testCase.clientIKEProposals,
				ESPProposals:   testCase.clientESPProposals,
			})
			waitForSessionConfiguration(t, client, events, 15*time.Second)
			exchangeTunnelEcho(t, client, server, ctx, ctx, clientAddress, serverAddress, 1, make([]byte, 64))

			traffic := classifyRecordedDatagrams(t, loopback.ike.snapshot(), false)
			_, response := findIKESAInitExchange(t, traffic.ike)
			selected, err := selectedIKETransforms(response.packet)
			if err != nil {
				t.Fatalf("parse selected IKE proposal: %v", err)
			}
			assertSelectedTransforms(t, selected, testCase.expected)
			sawInvalidKE := slices.ContainsFunc(traffic.ike, func(message recordedIKEMessage) bool {
				if message.datagram.inbound || !message.packet.response() {
					return false
				}
				_, found := notifyPayloadData(message.packet.payloads, notifyInvalidKEPayload)
				return found
			})
			if sawInvalidKE != testCase.expectInvalidKE {
				t.Fatalf("expected INVALID_KE_PAYLOAD %v, observed %v", testCase.expectInvalidKE, sawInvalidKE)
			}
		})
	}
}

func assertSelectedTransforms(t *testing.T, selected []saTransform, expected []saTransform) {
	t.Helper()
	compare := func(left saTransform, right saTransform) int {
		if left.kind != right.kind {
			return int(left.kind) - int(right.kind)
		}
		return int(left.id) - int(right.id)
	}
	selected = slices.Clone(selected)
	expected = slices.Clone(expected)
	slices.SortFunc(selected, compare)
	slices.SortFunc(expected, compare)
	if !slices.Equal(selected, expected) {
		t.Fatalf("unexpected selected IKE transforms: got %+v, expected %+v", selected, expected)
	}
}

func TestProposalStringsWithoutCommonProposal(t *testing.T) {
	t.Parallel()
	for index, testCase := range []struct {
		name               string
		serverIKEProposals []string
		clientIKEProposals []string
		serverESPProposals []string
		clientESPProposals []string
	}{
		{
			name:               "IKE",
			serverIKEProposals: []string{"aes128gcm16-prfsha256-modp2048"},
			clientIKEProposals: []string{"aes256gcm16-prfsha384-ecp384"},
		},
		{
			name:               "ESP",
			serverESPProposals: []string{"aes128gcm16"},
			clientESPProposals: []string{"aes256-sha256"},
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
					Authentication: ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
					IKEProposals:   testCase.serverIKEProposals,
					ESPProposals:   testCase.serverESPProposals,
				},
				clientAddress: netip.AddrFrom4([4]byte{10, 202, byte(index), 2}),
				serverAddress: netip.AddrFrom4([4]byte{10, 202, byte(index), 1}),
			}, loopback.transport)
			client, _ := newLoopbackTestClient(t, ctx, loopback, ikev2.ClientOptions{
				LocalID:        "client.test",
				RemoteID:       "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
				IKEProposals:   testCase.clientIKEProposals,
				ESPProposals:   testCase.clientESPProposals,
				Timing: ikev2.TimingOptions{
					RetransmissionDelays: []time.Duration{200 * time.Millisecond, 400 * time.Millisecond},
				},
			})
			waitClientFailure(t, client, 15*time.Second)
		})
	}
}

func TestInvalidProposalStringsRejected(t *testing.T) {
	t.Parallel()
	const (
		invalidIKEProposal = "aes128gcm16-prfsha256-notagroup"
		invalidESPProposal = "notacipher-sha256"
	)
	for _, testCase := range []struct {
		name     string
		proposal string
		ike      bool
	}{
		{name: "IKE", proposal: invalidIKEProposal, ike: true},
		{name: "ESP", proposal: invalidESPProposal},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			valid := "aes128gcm16-prfsha256-curve25519"
			validESP := "aes128gcm16"
			ikeProposals := []string{valid, testCase.proposal}
			espProposals := []string{validESP}
			if !testCase.ike {
				ikeProposals = []string{valid}
				espProposals = []string{validESP, testCase.proposal}
			}
			_, err := ikev2.NewClient(ikev2.ClientOptions{
				Context:        context.Background(),
				Server:         M.ParseSocksaddrHostPort("127.0.0.1", 500),
				RemoteID:       "server.test",
				Authentication: ikev2.ClientAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
				IKEProposals:   ikeProposals,
				ESPProposals:   espProposals,
			})
			if err == nil || !strings.Contains(err.Error(), testCase.proposal) {
				t.Fatalf("NewClient must reject the invalid proposal %q by name, got %v", testCase.proposal, err)
			}
			_, err = ikev2.NewServer(ikev2.ServerOptions{
				Context:          context.Background(),
				LocalID:          "server.test",
				Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(loopbackPSK)},
				AddressPools:     []netip.Prefix{netip.MustParsePrefix("10.203.0.2/32")},
				NewOutboundQueue: newTestOutboundQueue,
				IKEProposals:     ikeProposals,
				ESPProposals:     espProposals,
			})
			if err == nil || !strings.Contains(err.Error(), testCase.proposal) {
				t.Fatalf("NewServer must reject the invalid proposal %q by name, got %v", testCase.proposal, err)
			}
		})
	}
}

type strongSwanRawAlgorithms struct {
	encryption string
	keySize    string
	integrity  string
	prf        string
	dhGroup    string
}

func TestClientProposalStringsToStrongSwan(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	for _, testCase := range []struct {
		name               string
		serverIKEProposal  string
		clientIKEProposals []string
		espProposal        string
		ike                strongSwanRawAlgorithms
		child              strongSwanRawAlgorithms
	}{
		{
			name:              "AESGCM256-ECP521",
			serverIKEProposal: "aes256gcm16-prfsha384-ecp521",
			espProposal:       "aes256gcm16",
			ike:               strongSwanRawAlgorithms{encryption: "AES_GCM_16", keySize: "256", prf: "PRF_HMAC_SHA2_384", dhGroup: "ECP_521"},
			child:             strongSwanRawAlgorithms{encryption: "AES_GCM_16", keySize: "256"},
		},
		{
			name:              "AESCBC256-MODP3072",
			serverIKEProposal: "aes256-sha384-modp3072",
			espProposal:       "aes256-sha256",
			ike:               strongSwanRawAlgorithms{encryption: "AES_CBC", keySize: "256", integrity: "HMAC_SHA2_384_192", prf: "PRF_HMAC_SHA2_384", dhGroup: "MODP_3072"},
			child:             strongSwanRawAlgorithms{encryption: "AES_CBC", keySize: "256", integrity: "HMAC_SHA2_256_128"},
		},
		{
			name:              "AESCBC128-SHA1-MODP1024",
			serverIKEProposal: "aes128-sha1-modp1024",
			espProposal:       "aes128-sha1",
			ike:               strongSwanRawAlgorithms{encryption: "AES_CBC", keySize: "128", integrity: "HMAC_SHA1_96", prf: "PRF_HMAC_SHA1", dhGroup: "MODP_1024"},
			child:             strongSwanRawAlgorithms{encryption: "AES_CBC", keySize: "128", integrity: "HMAC_SHA1_96"},
		},
		{
			name:               "InvalidKEPayloadRetry-MODP4096",
			serverIKEProposal:  "aes128gcm16-prfsha512-modp4096",
			clientIKEProposals: []string{"aes128gcm16-prfsha512-curve25519-modp4096"},
			espProposal:        "aes128gcm16",
			ike:                strongSwanRawAlgorithms{encryption: "AES_GCM_16", keySize: "128", prf: "PRF_HMAC_SHA2_512", dhGroup: "MODP_4096"},
			child:              strongSwanRawAlgorithms{encryption: "AES_GCM_16", keySize: "128"},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{
				ikeProposal:        testCase.serverIKEProposal,
				espProposal:        testCase.espProposal,
				clientIKEProposals: testCase.clientIKEProposals,
			})
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
			evidence, err := readClientLifecycleSASnapshot(environment.server)
			if err != nil {
				t.Fatalf("read strongSwan SA: %v", err)
			}
			assertStrongSwanRawAlgorithms(t, evidence.raw, testCase.ike, testCase.child)
		})
	}
}

func assertStrongSwanRawAlgorithms(t *testing.T, raw string, ike strongSwanRawAlgorithms, child strongSwanRawAlgorithms) {
	t.Helper()
	expectFields := func(field string, expected ...string) {
		t.Helper()
		expected = slices.DeleteFunc(expected, func(value string) bool { return value == "" })
		values := rekeyRawFieldValues(raw, field)
		if !slices.Equal(values, expected) {
			t.Fatalf("strongSwan %s is %v, expected %v:\n%s", field, values, expected, boundedDiagnosticText(raw))
		}
	}
	expectFields("encr-alg", ike.encryption, child.encryption)
	expectFields("encr-keysize", ike.keySize, child.keySize)
	expectFields("integ-alg", ike.integrity, child.integrity)
	expectFields("prf-alg", ike.prf)
	expectFields("dh-group", ike.dhGroup)
}
