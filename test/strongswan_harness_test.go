package test

import (
	"bytes"
	"context"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	strongSwanImage             = "sing-ikev2-strongswan:6.0.1"
	strongSwanPostQuantumImage  = "sing-ikev2-strongswan:6.0.7"
	strongSwanConnection        = "interop"
	strongSwanDaemonLogFileName = "charon.log"
)

var (
	dockerRunToken    = strconv.FormatUint(rand.Uint64(), 36)
	dockerNameCounter atomic.Uint64

	strongSwanReadyOnce sync.Once
	strongSwanReadyErr  error

	strongSwanPostQuantumReadyOnce sync.Once
	strongSwanPostQuantumReadyErr  error
)

type strongSwanTemplateData struct {
	RemoteAddress         string
	RemoteTrafficSelector string
	LocalTrafficSelector  string
	AddressPool           string
	PresharedKey          string
	EAPUsername           string
	EAPPassword           string
	DNSServer             string
	DNSDomains            string
	KeyExchange           string
	ESPProposal           string
	Unique                string
	MOBIKE                bool
	ClientID              string
	WithoutEAPIdentity    bool
}

type strongSwanContainerOptions struct {
	NameSuffix          string
	TemplateName        string
	TemplateData        strongSwanTemplateData
	InnerAddress        string
	PublishDynamicPorts bool
	EnableIPv6          bool
	ResolveDNS          bool
	RSAPSS              bool
	RSAPSSTrailerField  bool
	LegacySignature     bool
	UserspaceESP        bool
	PostQuantum         bool
	TLSVersionMax       string
	NATKeepAliveSeconds int
	RetransmitTimeout   time.Duration
	CookieThreshold     int
	PKI                 *strongSwanTestPKI
}

type strongSwanContainer struct {
	name             string
	logsDirectory    string
	daemonLogPath    string
	initiationOutput string
	captureStopped   bool
	ikeAddress       netip.AddrPort
	nattAddress      netip.AddrPort
}

type strongSwanCommandResult struct {
	output string
	err    error
}

type strongSwanPing struct {
	result <-chan strongSwanCommandResult
	cancel context.CancelFunc
}

func requireStrongSwanPostQuantumInterop(t *testing.T) {
	t.Helper()
	requireStrongSwanInterop(t)
	strongSwanPostQuantumReadyOnce.Do(func() {
		strongSwanPostQuantumReadyErr = buildStrongSwanPostQuantumImage()
	})
	if strongSwanPostQuantumReadyErr != nil {
		t.Fatalf("prepare post-quantum strongSwan interoperability tests: %v", strongSwanPostQuantumReadyErr)
	}
}

func buildStrongSwanPostQuantumImage() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	_, err := runDockerCommand(ctx,
		"build",
		"--tag", strongSwanPostQuantumImage,
		"--file", filepath.Join("testdata", "strongswan", "Dockerfile.postquantum"),
		filepath.Join("testdata", "strongswan"),
	)
	return err
}

func requireStrongSwanInterop(t *testing.T) {
	t.Helper()
	strongSwanReadyOnce.Do(func() {
		strongSwanReadyErr = prepareStrongSwanInterop()
	})
	if strongSwanReadyErr != nil {
		t.Fatalf("prepare strongSwan interoperability tests: %v", strongSwanReadyErr)
	}
}

func prepareStrongSwanInterop() error {
	_, err := exec.LookPath("docker")
	if err != nil {
		return E.Cause(err, "find docker CLI")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = runDockerCommand(ctx, "info", "--format", "{{.ServerVersion}}")
	if err != nil {
		return E.Cause(err, "connect to docker daemon")
	}
	imageError := buildStrongSwanImage()
	if imageError != nil {
		return E.Cause(imageError, "build strongSwan interop image")
	}
	return nil
}

func buildStrongSwanImage() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, err := runDockerCommand(ctx, "build", "--tag", strongSwanImage, filepath.Join("testdata", "strongswan"))
	return err
}

func startStrongSwanContainer(t *testing.T, options strongSwanContainerOptions) *strongSwanContainer {
	t.Helper()
	if options.PostQuantum {
		requireStrongSwanPostQuantumInterop(t)
	} else {
		requireStrongSwanInterop(t)
	}
	if options.RSAPSSTrailerField && !options.RSAPSS {
		t.Fatal("strongSwan RSA-PSS trailer field requires RSA-PSS authentication")
	}
	workspace := t.TempDir()
	err := os.Chmod(filepath.Dir(workspace), 0o755)
	if err != nil {
		t.Fatalf("make strongSwan workspace parent traversable: %v", err)
	}
	err = os.Chmod(workspace, 0o755)
	if err != nil {
		t.Fatalf("make strongSwan workspace traversable: %v", err)
	}
	logsDirectory := filepath.Join(workspace, "logs")
	err = os.Mkdir(logsDirectory, 0o777)
	if err != nil {
		t.Fatalf("create strongSwan log directory: %v", err)
	}
	err = os.Chmod(logsDirectory, 0o777)
	if err != nil {
		t.Fatalf("make strongSwan log directory writable: %v", err)
	}
	configurationPath := filepath.Join(workspace, "swanctl.conf")
	renderStrongSwanConfiguration(t, options.TemplateName, configurationPath, options.TemplateData)
	containerName := dockerContainerName(t, options.NameSuffix)
	arguments := []string{
		"run",
		"--detach",
		"--name", containerName,
		"--privileged",
		"--add-host", "host.docker.internal:host-gateway",
		"--volume", configurationPath + ":/etc/swanctl/swanctl.conf:ro",
		"--volume", logsDirectory + ":/interop/logs",
	}
	if options.PKI != nil {
		credentialVolumes := writeStrongSwanCredentials(t, workspace, *options.PKI)
		for volumeIndex := range credentialVolumes {
			arguments = append(arguments, "--volume", credentialVolumes[volumeIndex])
		}
	}
	if options.TemplateData.RemoteAddress != "" {
		arguments = append(arguments, "--env", "IKEV2_REMOTE_ADDRESS="+options.TemplateData.RemoteAddress)
		arguments = append(arguments, registerCaptureHostServerPorts(t, filepath.Join(logsDirectory, "outer.pcap"))...)
	}
	if options.InnerAddress != "" {
		arguments = append(arguments, "--env", "IKEV2_INNER_ADDRESS="+options.InnerAddress)
	}
	if options.EnableIPv6 {
		arguments = append(arguments, "--env", "IKEV2_ENABLE_IPV6=yes")
	}
	if options.ResolveDNS {
		arguments = append(arguments, "--env", "IKEV2_RESOLVE_DNS=yes")
	}
	if options.RSAPSS {
		arguments = append(arguments, "--env", "IKEV2_RSA_PSS=yes")
	}
	if options.RSAPSSTrailerField {
		arguments = append(arguments, "--env", "IKEV2_RSA_PSS_TRAILERFIELD=yes")
	}
	if options.LegacySignature {
		arguments = append(arguments, "--env", "IKEV2_SIGNATURE_AUTHENTICATION=no")
	}
	if options.UserspaceESP {
		arguments = append(arguments, "--env", "IKEV2_USERSPACE_ESP=yes")
	}
	if options.TLSVersionMax != "" {
		arguments = append(arguments, "--env", "IKEV2_TLS_VERSION_MAX="+options.TLSVersionMax)
	}
	if options.NATKeepAliveSeconds > 0 {
		arguments = append(arguments, "--env", "IKEV2_NAT_KEEP_ALIVE_SECONDS="+strconv.Itoa(options.NATKeepAliveSeconds))
	}
	if options.RetransmitTimeout > 0 {
		arguments = append(arguments, "--env", "IKEV2_RETRANSMIT_TIMEOUT="+strconv.FormatFloat(options.RetransmitTimeout.Seconds(), 'f', -1, 64))
	}
	if options.CookieThreshold > 0 {
		arguments = append(arguments, "--env", "IKEV2_COOKIE_THRESHOLD="+strconv.Itoa(options.CookieThreshold))
	}
	if options.PublishDynamicPorts {
		arguments = append(arguments,
			"--publish", "127.0.0.1::500/udp",
			"--publish", "127.0.0.1::4500/udp",
		)
	}
	if options.PostQuantum {
		arguments = append(arguments, strongSwanPostQuantumImage)
	} else {
		arguments = append(arguments, strongSwanImage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, err = runDockerCommand(ctx, arguments...)
	cancel()
	if err != nil {
		cleanupContext, cancelCleanup := context.WithTimeout(context.Background(), 20*time.Second)
		_, cleanupErr := runDockerCommand(cleanupContext, "rm", "--force", containerName)
		cancelCleanup()
		if cleanupErr != nil && !strings.Contains(cleanupErr.Error(), "No such container") {
			t.Logf("remove failed strongSwan container: %v", cleanupErr)
		}
		t.Fatalf("start strongSwan container: %v", err)
	}
	container := &strongSwanContainer{
		name:          containerName,
		logsDirectory: logsDirectory,
		daemonLogPath: filepath.Join(logsDirectory, strongSwanDaemonLogFileName),
	}
	t.Cleanup(func() {
		failed := t.Failed()
		diagnostics := ""
		if failed {
			diagnostics = container.diagnosticsSummary()
		}
		cleanupContext, cancelCleanup := context.WithTimeout(context.Background(), 20*time.Second)
		_, cleanupErr := runDockerCommand(cleanupContext, "rm", "--force", container.name)
		cancelCleanup()
		if cleanupErr != nil {
			t.Logf("remove strongSwan container: %v", cleanupErr)
		}
		if failed {
			t.Logf("strongSwan diagnostics:\n%s", diagnostics)
		}
	})
	if options.PublishDynamicPorts {
		for _, mapping := range []struct {
			port    string
			address *netip.AddrPort
		}{
			{"500/udp", &container.ikeAddress},
			{"4500/udp", &container.nattAddress},
		} {
			portContext, cancelPort := context.WithTimeout(context.Background(), 5*time.Second)
			portOutput, portError := runDockerCommand(portContext, "port", container.name, mapping.port)
			cancelPort()
			if portError != nil {
				t.Fatalf("read strongSwan published port %s: %v", mapping.port, portError)
			}
			*mapping.address, portError = netip.ParseAddrPort(strings.TrimSpace(portOutput))
			if portError != nil {
				t.Fatalf("parse strongSwan published port %s: %v", mapping.port, portError)
			}
		}
	}
	container.waitForDaemon(t)
	loadContext, cancelLoad := context.WithTimeout(context.Background(), 20*time.Second)
	loadOutput, err := runDockerCommand(loadContext, "exec", container.name, "swanctl", "--load-all", "--noprompt")
	cancelLoad()
	if err != nil {
		t.Fatalf("load strongSwan configuration: %v", err)
	}
	if !strings.Contains(loadOutput, "successfully loaded") {
		t.Fatalf("strongSwan did not load configuration:\n%s", loadOutput)
	}
	return container
}

func renderStrongSwanConfiguration(t *testing.T, templateName string, destination string, data strongSwanTemplateData) {
	t.Helper()
	templatePath := filepath.Join("testdata", "strongswan", templateName)
	configurationTemplate, err := template.ParseFiles(templatePath)
	if err != nil {
		t.Fatalf("parse strongSwan configuration template: %v", err)
	}
	configurationFile, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		t.Fatalf("create strongSwan configuration: %v", err)
	}
	err = configurationTemplate.Execute(configurationFile, data)
	closeErr := configurationFile.Close()
	if err != nil {
		t.Fatalf("render strongSwan configuration: %v", err)
	}
	if closeErr != nil {
		t.Fatalf("close strongSwan configuration: %v", closeErr)
	}
}

func writeStrongSwanCredentials(t *testing.T, workspace string, testPKI strongSwanTestPKI) []string {
	t.Helper()
	credentialsDirectory := filepath.Join(workspace, "credentials")
	err := os.Mkdir(credentialsDirectory, 0o755)
	if err != nil {
		t.Fatalf("create strongSwan credential directory: %v", err)
	}
	credentials := []struct {
		name      string
		container string
		content   []byte
	}{
		{name: "root-ca.pem", container: "/etc/swanctl/x509ca/root-ca.pem", content: testPKI.rootCertificatePEM},
		{name: "intermediate-ca.pem", container: "/etc/swanctl/x509ca/intermediate-ca.pem", content: testPKI.intermediateCertificatePEM},
		{name: "server-cert.pem", container: "/etc/swanctl/x509/server-cert.pem", content: testPKI.serverCertificatePEM},
		{name: "server-key.pem", container: strongSwanPrivateKeyDirectory(testPKI.serverPrivateKeyPEM) + "/server-key.pem", content: testPKI.serverPrivateKeyPEM},
		{name: "client-cert.pem", container: "/etc/swanctl/x509/client-cert.pem", content: testPKI.clientCertificatePEM},
		{name: "client-key.pem", container: strongSwanPrivateKeyDirectory(testPKI.clientPrivateKeyPEM) + "/client-key.pem", content: testPKI.clientPrivateKeyPEM},
	}
	volumes := make([]string, 0, len(credentials))
	for credentialIndex := range credentials {
		credential := credentials[credentialIndex]
		credentialPath := filepath.Join(credentialsDirectory, credential.name)
		credentialFile, openError := os.OpenFile(credentialPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if openError != nil {
			t.Fatalf("create strongSwan credential %s: %v", credential.name, openError)
		}
		_, writeError := credentialFile.Write(credential.content)
		closeError := credentialFile.Close()
		if writeError != nil {
			t.Fatalf("write strongSwan credential %s: %v", credential.name, writeError)
		}
		if closeError != nil {
			t.Fatalf("close strongSwan credential %s: %v", credential.name, closeError)
		}
		volumes = append(volumes, credentialPath+":"+credential.container+":ro")
	}
	return volumes
}

func strongSwanPrivateKeyDirectory(privateKeyPEM []byte) string {
	if bytes.HasPrefix(privateKeyPEM, []byte("-----BEGIN RSA PRIVATE KEY-----")) {
		return "/etc/swanctl/rsa"
	}
	return "/etc/swanctl/pkcs8"
}

func (c *strongSwanContainer) waitForDaemon(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, lastErr = runDockerCommand(ctx, "exec", c.name, "swanctl", "--stats")
		cancel()
		if lastErr == nil {
			_, logError := os.ReadFile(c.daemonLogPath)
			if logError != nil {
				t.Fatalf("read strongSwan daemon file log after VICI became ready: %v", logError)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("wait for strongSwan VICI socket: %v", lastErr)
}

func (c *strongSwanContainer) initiate(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	output, err := runDockerCommand(ctx,
		"exec", c.name,
		"swanctl", "--initiate", "--child", strongSwanConnection,
	)
	cancel()
	if err != nil {
		t.Fatalf("initiate strongSwan CHILD_SA: %v", err)
	}
	if !strings.Contains(output, "CHILD_SA "+strongSwanConnection+"{") || !strings.Contains(output, "established") {
		t.Fatalf("strongSwan did not establish CHILD_SA:\n%s", output)
	}
	c.initiationOutput = output
}

func (c *strongSwanContainer) initiateExpectFailure(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	output, err := runDockerCommand(ctx,
		"exec", c.name,
		"swanctl", "--initiate", "--child", strongSwanConnection,
	)
	cancel()
	if err == nil {
		t.Fatalf("strongSwan unexpectedly established CHILD_SA:\n%s", output)
	}
	return output
}

func (c *strongSwanContainer) assertNoKernelChild(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var listOutput string
	var stateOutput string
	var policyOutput string
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		listOutput, lastErr = runDockerCommand(ctx, "exec", c.name, "swanctl", "--list-sas")
		cancel()
		if lastErr != nil {
			t.Fatalf("list strongSwan SAs after rejected authentication: %v", lastErr)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
		stateOutput, lastErr = runDockerCommand(ctx, "exec", c.name, "ip", "xfrm", "state", "list", "nokeys")
		cancel()
		if lastErr != nil {
			t.Fatalf("list strongSwan XFRM states after rejected authentication: %v", lastErr)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
		policyOutput, lastErr = runDockerCommand(ctx, "exec", c.name, "ip", "xfrm", "policy")
		cancel()
		if lastErr != nil {
			t.Fatalf("list strongSwan XFRM policies after rejected authentication: %v", lastErr)
		}
		if !strings.Contains(listOutput, "INSTALLED") && strings.TrimSpace(stateOutput) == "" && !hasXFRMTunnelPolicy(policyOutput) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("rejected authentication left a usable CHILD_SA:\nSAs:\n%s\nXFRM states:\n%s\nXFRM policies:\n%s", listOutput, stateOutput, policyOutput)
}

func (c *strongSwanContainer) assertRSAPSSCertificateAuthentication(
	t *testing.T,
	explicitTrailerField bool,
	responderSignatureScheme string,
) {
	t.Helper()
	configurationContext, cancelConfiguration := context.WithTimeout(context.Background(), 5*time.Second)
	configurationOutput, err := runDockerCommand(
		configurationContext,
		"exec", c.name, "sh", "-c", "grep '^   rsa_pss' /etc/strongswan.conf",
	)
	cancelConfiguration()
	if err != nil {
		t.Fatalf("read strongSwan RSA-PSS configuration: %v", err)
	}
	expectedTrailerSetting := "rsa_pss_trailerfield = no"
	if explicitTrailerField {
		expectedTrailerSetting = "rsa_pss_trailerfield = yes"
	}
	if !strings.Contains(configurationOutput, "rsa_pss = yes") || !strings.Contains(configurationOutput, expectedTrailerSetting) {
		t.Fatalf("unexpected strongSwan RSA-PSS configuration:\n%s", configurationOutput)
	}
	c.waitForDaemonLogEntries(t,
		"authentication of 'client.test' (myself) with RSA_EMSA_PSS_SHA2_256_SALT_32 successful",
		"authentication of 'server.test' with "+responderSignatureScheme+" successful",
		"sending issuer cert \"CN=sing-ikev2 test intermediate CA\"",
		"received issuer cert \"CN=sing-ikev2 test intermediate CA\"",
	)
}

func (c *strongSwanContainer) waitForDaemonLogEntries(t *testing.T, expectedLogEntries ...string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var logsOutput string
	var logsError error
	var missingLogEntry string
	for time.Now().Before(deadline) {
		daemonLog, readError := os.ReadFile(c.daemonLogPath)
		logsError = readError
		if logsError == nil {
			logsOutput = string(daemonLog) + c.initiationOutput
			missingLogEntry = ""
			for logEntryIndex := range expectedLogEntries {
				if !strings.Contains(logsOutput, expectedLogEntries[logEntryIndex]) {
					missingLogEntry = expectedLogEntries[logEntryIndex]
					break
				}
			}
			if missingLogEntry == "" {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if logsError != nil {
		t.Fatalf("read strongSwan daemon logs: %v", logsError)
	}
	t.Fatalf("strongSwan logs did not prove %q:\n%s", missingLogEntry, boundedDiagnosticText(logsOutput))
}

func (c *strongSwanContainer) assertNegotiatedTLSVersion(t *testing.T, version string) {
	t.Helper()
	expectedLogEntry := "negotiated TLS " + version
	deadline := time.Now().Add(5 * time.Second)
	var logsOutput string
	var logsError error
	for time.Now().Before(deadline) {
		logsContext, cancelLogs := context.WithTimeout(context.Background(), time.Second)
		logsOutput, logsError = runDockerCommand(logsContext, "logs", c.name)
		cancelLogs()
		if logsError == nil && strings.Contains(logsOutput, expectedLogEntry) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	if logsError != nil {
		t.Fatalf("read strongSwan EAP-TLS logs: %v", logsError)
	}
	t.Fatalf("strongSwan did not report %q:\n%s", expectedLogEntry, boundedDiagnosticText(logsOutput))
}

func hasXFRMTunnelPolicy(output string) bool {
	for line := range strings.SplitSeq(output, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "dir ") {
			return true
		}
	}
	return false
}

func (c *strongSwanContainer) waitForInstalledChild(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastOutput string
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		lastOutput, lastErr = runDockerCommand(ctx, "exec", c.name, "swanctl", "--list-sas")
		cancel()
		if lastErr == nil && strings.Contains(lastOutput, strongSwanConnection+":") && strings.Contains(lastOutput, "INSTALLED") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("list strongSwan SAs: %v", lastErr)
	}
	t.Fatalf("strongSwan CHILD_SA was not installed:\n%s", lastOutput)
}

func (c *strongSwanContainer) waitForNoSA(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	var lastOutput string
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		lastOutput, lastErr = runDockerCommand(ctx, "exec", c.name, "swanctl", "--list-sas")
		cancel()
		if lastErr == nil && strings.TrimSpace(lastOutput) == "" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("list strongSwan SAs: %v", lastErr)
	}
	t.Fatalf("strongSwan still holds an SA:\n%s", lastOutput)
}

func (c *strongSwanContainer) waitForNegotiatedAlgorithms(t *testing.T, expectedEntries ...string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastOutput string
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		lastOutput, lastErr = runDockerCommand(ctx, "exec", c.name, "swanctl", "--list-sas")
		cancel()
		if lastErr == nil {
			missing := false
			for entryIndex := range expectedEntries {
				if !strings.Contains(lastOutput, expectedEntries[entryIndex]) {
					missing = true
					break
				}
			}
			if !missing {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("list strongSwan SAs: %v", lastErr)
	}
	t.Fatalf("strongSwan did not negotiate %v:\n%s", expectedEntries, lastOutput)
}

func (c *strongSwanContainer) startPing(t *testing.T, sourceAddress string, destinationAddress string) *strongSwanPing {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	command := exec.CommandContext(ctx,
		"docker", "exec", c.name,
		"ping", "-n", "-c", "1", "-W", "10", "-I", sourceAddress, destinationAddress,
	)
	var commandOutput bytes.Buffer
	command.Stdout = &commandOutput
	command.Stderr = &commandOutput
	resultChannel := make(chan strongSwanCommandResult, 1)
	err := command.Start()
	if err != nil {
		cancel()
		t.Fatalf("start strongSwan inner ping: %v", err)
	}
	go func() {
		waitErr := command.Wait()
		resultChannel <- strongSwanCommandResult{output: commandOutput.String(), err: waitErr}
	}()
	return &strongSwanPing{result: resultChannel, cancel: cancel}
}

func (p *strongSwanPing) wait(t *testing.T) {
	t.Helper()
	defer p.cancel()
	result := <-p.result
	if result.err != nil {
		t.Fatalf("strongSwan inner ping failed: %v\n%s", result.err, result.output)
	}
	if !strings.Contains(result.output, "1 received") {
		t.Fatalf("strongSwan inner ping did not receive reply:\n%s", result.output)
	}
}

func (c *strongSwanContainer) stopCapture(t *testing.T) string {
	t.Helper()
	capturePath := filepath.Join(c.logsDirectory, "outer.pcap")
	if c.captureStopped {
		return capturePath
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	_, err := runDockerCommand(ctx, "exec", c.name, "sh", "-c",
		`pid=$(cat /run/strongswan-interop-tcpdump.pid); kill -INT "$pid"; attempt=0; while [ -d /proc/$pid ] && ! grep -q '^State:.*Z' /proc/$pid/status; do attempt=$((attempt+1)); [ $attempt -lt 500 ] || exit 1; sleep 0.01; done`)
	cancel()
	if err != nil {
		t.Fatalf("stop strongSwan packet capture: %v", err)
	}
	c.captureStopped = true
	return capturePath
}

func (c *strongSwanContainer) diagnosticsSummary() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var diagnostics strings.Builder
	diagnostics.WriteString(c.daemonLogPath)
	diagnostics.WriteByte('\n')
	daemonLog, err := os.ReadFile(c.daemonLogPath)
	if err != nil {
		diagnostics.WriteString(err.Error())
	} else {
		diagnostics.WriteString(boundedDiagnosticText(string(daemonLog)))
	}
	diagnostics.WriteByte('\n')
	for _, command := range [][]string{
		{"exec", c.name, "swanctl", "--list-sas"},
		{"exec", c.name, "ip", "-s", "xfrm", "state", "list", "nokeys"},
		{"exec", c.name, "ip", "-s", "xfrm", "policy"},
	} {
		diagnostics.WriteString(strings.Join(command, " "))
		diagnostics.WriteByte('\n')
		output, err := runDockerCommand(ctx, command...)
		if err != nil {
			diagnostics.WriteString(boundedDiagnosticText(err.Error()))
			diagnostics.WriteByte('\n')
			continue
		}
		diagnostics.WriteString(boundedDiagnosticText(output))
		if !strings.HasSuffix(output, "\n") {
			diagnostics.WriteByte('\n')
		}
	}
	return diagnostics.String()
}

func boundedDiagnosticText(output string) string {
	const maximumDiagnosticBytes = 32 * 1024
	if len(output) <= maximumDiagnosticBytes {
		return output
	}
	return "[... diagnostic output truncated ...]\n" + output[len(output)-maximumDiagnosticBytes:]
}

func runDockerCommand(ctx context.Context, arguments ...string) (string, error) {
	command := exec.CommandContext(ctx, "docker", arguments...)
	output, err := command.CombinedOutput()
	if err != nil {
		return string(output), E.Cause(err, "docker ", strings.Join(arguments, " "), ": ", strings.TrimSpace(string(output)))
	}
	return string(output), nil
}

func dockerContainerName(t *testing.T, suffix string) string {
	return "sing-ikev2-" + sanitizeDockerName(t.Name()+"-"+suffix) + "-" + dockerRunToken + "-" + strconv.FormatUint(dockerNameCounter.Add(1), 36)
}

func sanitizeDockerName(name string) string {
	var sanitized strings.Builder
	for _, character := range strings.ToLower(name) {
		switch {
		case character >= 'a' && character <= 'z':
			sanitized.WriteRune(character)
		case character >= '0' && character <= '9':
			sanitized.WriteRune(character)
		default:
			sanitized.WriteByte('-')
		}
	}
	return strings.Trim(sanitized.String(), "-")
}
