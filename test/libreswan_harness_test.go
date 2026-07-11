package test

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"text/template"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	libreswanInteropPSK        = "sing-ikev2-interop"
	libreswanImage             = "sing-ikev2-libreswan:5.2"
	libreswanConnection        = "interop"
	libreswanDaemonLogFileName = "pluto.log"
)

var (
	libreswanReadyOnce sync.Once
	libreswanReadyErr  error
)

type libreswanTemplateData struct {
	RemoteAddress         string
	RemoteTrafficSelector string
	LocalTrafficSelector  string
	AddressPool           string
	PresharedKey          string
}

type libreswanContainerOptions struct {
	NameSuffix   string
	TemplateName string
	TemplateData libreswanTemplateData
}

type libreswanContainer struct {
	name             string
	logsDirectory    string
	daemonLogPath    string
	initiationOutput string
}

type libreswanCommandResult struct {
	output string
	err    error
}

type libreswanPing struct {
	result <-chan libreswanCommandResult
	cancel context.CancelFunc
}

func requireLibreswanInterop(t *testing.T) {
	t.Helper()
	libreswanReadyOnce.Do(func() {
		libreswanReadyErr = prepareLibreswanInterop()
	})
	if libreswanReadyErr != nil {
		t.Fatalf("prepare Libreswan interoperability tests: %v", libreswanReadyErr)
	}
}

func prepareLibreswanInterop() error {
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
	imageError := buildLibreswanImage()
	if imageError != nil {
		return E.Cause(imageError, "build Libreswan interop image")
	}
	return nil
}

func buildLibreswanImage() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	_, err := runDockerCommand(ctx, "build", "--tag", libreswanImage, filepath.Join("testdata", "libreswan"))
	return err
}

func startLibreswanContainer(t *testing.T, options libreswanContainerOptions) *libreswanContainer {
	t.Helper()
	requireLibreswanInterop(t)
	workspace := t.TempDir()
	err := os.Chmod(filepath.Dir(workspace), 0o755)
	if err != nil {
		t.Fatalf("make Libreswan workspace parent traversable: %v", err)
	}
	err = os.Chmod(workspace, 0o755)
	if err != nil {
		t.Fatalf("make Libreswan workspace traversable: %v", err)
	}
	logsDirectory := filepath.Join(workspace, "logs")
	err = os.Mkdir(logsDirectory, 0o777)
	if err != nil {
		t.Fatalf("create Libreswan log directory: %v", err)
	}
	err = os.Chmod(logsDirectory, 0o777)
	if err != nil {
		t.Fatalf("make Libreswan log directory writable: %v", err)
	}
	configurationPath := filepath.Join(workspace, "interop.conf")
	renderLibreswanTemplate(t, options.TemplateName, configurationPath, options.TemplateData)
	secretsPath := filepath.Join(workspace, "interop.secrets")
	renderLibreswanTemplate(t, "secrets.tmpl", secretsPath, options.TemplateData)
	containerName := dockerContainerName(t, options.NameSuffix)
	arguments := []string{
		"run",
		"--detach",
		"--name", containerName,
		"--privileged",
		"--add-host", "host.docker.internal:host-gateway",
		"--volume", configurationPath + ":/etc/ipsec.d/interop.conf:ro",
		"--volume", secretsPath + ":/etc/ipsec.d/interop.secrets:ro",
		"--volume", logsDirectory + ":/interop/logs",
	}
	if options.TemplateData.RemoteAddress != "" {
		arguments = append(arguments, "--env", "IKEV2_REMOTE_ADDRESS="+options.TemplateData.RemoteAddress)
		arguments = append(arguments, registerCaptureHostServerPorts(t, filepath.Join(logsDirectory, "outer.pcap"))...)
	}
	arguments = append(arguments, libreswanImage)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, err = runDockerCommand(ctx, arguments...)
	cancel()
	if err != nil {
		cleanupContext, cancelCleanup := context.WithTimeout(context.Background(), 20*time.Second)
		_, cleanupError := runDockerCommand(cleanupContext, "rm", "--force", containerName)
		cancelCleanup()
		if cleanupError != nil && !strings.Contains(cleanupError.Error(), "No such container") {
			t.Logf("remove failed Libreswan container: %v", cleanupError)
		}
		t.Fatalf("start Libreswan container: %v", err)
	}
	container := &libreswanContainer{
		name:          containerName,
		logsDirectory: logsDirectory,
		daemonLogPath: filepath.Join(logsDirectory, libreswanDaemonLogFileName),
	}
	t.Cleanup(func() {
		failed := t.Failed()
		diagnostics := ""
		if failed {
			diagnostics = container.diagnosticsSummary()
		}
		cleanupContext, cancelCleanup := context.WithTimeout(context.Background(), 20*time.Second)
		_, cleanupError := runDockerCommand(cleanupContext, "rm", "--force", container.name)
		cancelCleanup()
		if cleanupError != nil {
			t.Logf("remove Libreswan container: %v", cleanupError)
		}
		if failed {
			t.Logf("Libreswan diagnostics:\n%s", diagnostics)
		}
	})
	container.waitForDaemon(t)
	return container
}

func renderLibreswanTemplate(t *testing.T, templateName string, destination string, data libreswanTemplateData) {
	t.Helper()
	templatePath := filepath.Join("testdata", "libreswan", templateName)
	configurationTemplate, err := template.ParseFiles(templatePath)
	if err != nil {
		t.Fatalf("parse Libreswan template: %v", err)
	}
	destinationFile, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		t.Fatalf("create rendered Libreswan file: %v", err)
	}
	err = configurationTemplate.Execute(destinationFile, data)
	closeError := destinationFile.Close()
	if err != nil {
		t.Fatalf("render Libreswan template: %v", err)
	}
	if closeError != nil {
		t.Fatalf("close rendered Libreswan file: %v", closeError)
	}
}

func (c *libreswanContainer) waitForDaemon(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var daemonLog []byte
	var lastError error
	for time.Now().Before(deadline) {
		daemonLog, lastError = os.ReadFile(c.daemonLogPath)
		if lastError == nil &&
			bytes.Contains(daemonLog, []byte(`addconn: "interop": added IKEv2 connection`)) &&
			bytes.Contains(daemonLog, []byte(`addconn: "interop": oriented IKEv2 connection`)) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	if lastError != nil {
		t.Fatalf("wait for Libreswan connection orientation: %v", lastError)
	}
	t.Fatalf("Libreswan did not add and orient the connection:\n%s", daemonLog)
}

func (c *libreswanContainer) initiate(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	output, err := runDockerCommand(ctx, "exec", c.name, "ipsec", "up", libreswanConnection)
	cancel()
	if err != nil {
		t.Fatalf("initiate Libreswan Child SA: %v", err)
	}
	if !strings.Contains(output, "initiator established IKE SA") {
		t.Fatalf("Libreswan did not establish IKE SA:\n%s", output)
	}
	c.initiationOutput = output
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "initiator established Child SA using #") &&
			strings.Contains(line, "IPsec tunnel [") {
			return line
		}
	}
	t.Fatalf("Libreswan did not establish Child SA:\n%s", output)
	return ""
}

func (c *libreswanContainer) startPing(t *testing.T, sourceAddress string, destinationAddress string) *libreswanPing {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	command := exec.CommandContext(ctx,
		"docker", "exec", c.name,
		"ping", "-n", "-c", "1", "-W", "10", "-I", sourceAddress, destinationAddress,
	)
	var commandOutput bytes.Buffer
	command.Stdout = &commandOutput
	command.Stderr = &commandOutput
	resultChannel := make(chan libreswanCommandResult, 1)
	err := command.Start()
	if err != nil {
		cancel()
		t.Fatalf("start Libreswan inner ping: %v", err)
	}
	go func() {
		waitError := command.Wait()
		resultChannel <- libreswanCommandResult{output: commandOutput.String(), err: waitError}
	}()
	return &libreswanPing{result: resultChannel, cancel: cancel}
}

func (p *libreswanPing) wait(t *testing.T) {
	t.Helper()
	defer p.cancel()
	result := <-p.result
	if result.err != nil {
		t.Fatalf("Libreswan inner ping failed: %v\n%s", result.err, result.output)
	}
	if !strings.Contains(result.output, "1 received") {
		t.Fatalf("Libreswan inner ping did not receive reply:\n%s", result.output)
	}
}

func (c *libreswanContainer) trafficStatus(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	output, err := runDockerCommand(ctx, "exec", c.name, "ipsec", "trafficstatus")
	cancel()
	if err != nil {
		t.Fatalf("read Libreswan traffic status: %v", err)
	}
	return output
}

func (c *libreswanContainer) diagnosticsSummary() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var diagnostics strings.Builder
	daemonLog, readError := os.ReadFile(c.daemonLogPath)
	if readError != nil {
		diagnostics.WriteString(boundedDiagnosticText(readError.Error()))
		diagnostics.WriteByte('\n')
	} else {
		diagnostics.WriteString(boundedDiagnosticText(string(daemonLog)))
		if len(daemonLog) != 0 && daemonLog[len(daemonLog)-1] != '\n' {
			diagnostics.WriteByte('\n')
		}
	}
	if c.initiationOutput != "" {
		diagnostics.WriteString(c.initiationOutput)
		if !strings.HasSuffix(c.initiationOutput, "\n") {
			diagnostics.WriteByte('\n')
		}
	}
	for _, command := range [][]string{
		{"logs", "--tail", "120", c.name},
		{"exec", c.name, "ipsec", "status"},
		{"exec", c.name, "ipsec", "trafficstatus"},
		{"exec", c.name, "ip", "-s", "xfrm", "state", "list", "nokeys"},
		{"exec", c.name, "ip", "-s", "xfrm", "policy"},
	} {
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
