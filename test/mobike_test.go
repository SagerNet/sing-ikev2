package test

import (
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
)

func TestStrongSwanMOBIKEEAPMSCHAPv2ClientToServer(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	testPKI := generateStrongSwanTestPKI(t, strongSwanTestPKISpec{})
	clientAddress := netip.MustParseAddr("10.121.0.2")
	serverAddress := netip.MustParseAddr("10.121.0.1")
	strongSwanClient := exerciseStrongSwanAuthenticatedTunnel(t,
		ikev2.ServerOptions{
			Certificate:    testPKI.serverCertificatePEM,
			Key:            testPKI.serverPrivateKeyPEM,
			Authentication: ikev2.ServerAuthenticationOptions{Users: []ikev2.User{{Username: strongSwanEAPUsername, Password: strongSwanEAPPassword}}},
		},
		strongSwanContainerOptions{
			NameSuffix:   "mobike-eap-client",
			TemplateName: "mobike-eap-client.conf.tmpl",
			TemplateData: strongSwanTemplateData{
				RemoteAddress:         "host.docker.internal",
				RemoteTrafficSelector: serverAddress.String() + "/32",
				EAPUsername:           strongSwanEAPUsername,
				EAPPassword:           strongSwanEAPPassword,
			},
			PKI: &testPKI,
		},
		clientAddress,
		serverAddress,
	)
	assertStrongSwanNegotiatedMOBIKE(t, strongSwanClient)
}

func assertStrongSwanNegotiatedMOBIKE(t *testing.T, container *strongSwanContainer) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var daemonLog string
	for time.Now().Before(deadline) {
		logContent, readError := os.ReadFile(container.daemonLogPath)
		if readError == nil {
			daemonLog = string(logContent)
			if strings.Contains(daemonLog, "peer supports MOBIKE, but disabled in config") {
				t.Fatal("strongSwan disabled MOBIKE in its own configuration")
			}
			if strings.Contains(daemonLog, "peer supports MOBIKE") {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("strongSwan did not observe a MOBIKE_SUPPORTED notification from the server:\n%s", daemonLog)
}
