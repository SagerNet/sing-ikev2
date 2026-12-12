package test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// OrbStack translates addresses between the macOS host and containers.
const (
	noNATPeerRoleEnvironment   = "IKEV2_NO_NAT_PEER_ROLE"
	noNATPeerRemoteEnvironment = "IKEV2_NO_NAT_PEER_REMOTE"
	noNATPeerBinaryPath        = "/peer/ikev2.test"
	noNATPeerStateDirectory    = "/peer/state"
	noNATPeerReadyFile         = "ready"
	noNATPeerReleaseFile       = "release"
	noNATPeerRoleClient        = "client"
	noNATPeerRoleServer        = "server"
)

var (
	noNATClientAddress = netip.MustParsePrefix("10.81.0.2/32")
	noNATServerAddress = netip.MustParsePrefix("10.81.0.1/32")
)

func TestClientToStrongSwanServerWithoutNAT(t *testing.T) {
	t.Parallel()
	topology := newNoNATTopology(t)
	strongSwanServer := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "server",
		TemplateName: "server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: noNATServerAddress.String(),
			AddressPool:          noNATClientAddress.String(),
			PresharedKey:         strongSwanInteropPSK,
		},
		InnerAddress: noNATServerAddress.String(),
		Network:      topology.network,
	})
	strongSwanAddress := dockerNetworkAddress(t, strongSwanServer.name, topology.network)
	peer := topology.startPeer(t, noNATPeerRoleClient, strongSwanAddress)
	peerReport := peer.waitReady(t)
	if peerReport != peer.address.String() {
		t.Fatalf("Go client reports local address %q, but its container address is %s", peerReport, peer.address)
	}
	strongSwanServer.waitForInstalledChild(t)
	ping := strongSwanServer.startPing(t, noNATServerAddress.Addr().String(), noNATClientAddress.Addr().String())
	ping.wait(t)
	strongSwanServer.assertForcedNATTraversalWithoutNAT(t, strongSwanAddress, peer.address)
	peer.finish(t)
	strongSwanServer.assertNoNATCapture(t)
}

func TestStrongSwanClientToServerWithoutNAT(t *testing.T) {
	t.Parallel()
	topology := newNoNATTopology(t)
	peer := topology.startPeer(t, noNATPeerRoleServer, netip.Addr{})
	peer.waitReady(t)
	strongSwanClient := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "client",
		TemplateName: "client.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			RemoteAddress:         peer.address.String(),
			RemoteTrafficSelector: noNATServerAddress.String(),
			PresharedKey:          strongSwanInteropPSK,
		},
		Network: topology.network,
	})
	strongSwanAddress := dockerNetworkAddress(t, strongSwanClient.name, topology.network)
	strongSwanClient.initiate(t)
	ping := strongSwanClient.startPing(t, noNATClientAddress.Addr().String(), noNATServerAddress.Addr().String())
	ping.wait(t)
	strongSwanClient.assertForcedNATTraversalWithoutNAT(t, strongSwanAddress, peer.address)
	peer.finish(t)
	strongSwanClient.assertNoNATCapture(t)
}

func (c *strongSwanContainer) assertForcedNATTraversalWithoutNAT(t *testing.T, strongSwanAddress netip.Addr, peerAddress netip.Addr) {
	t.Helper()
	c.waitForDaemonLogEntries(t, "remote host is behind NAT")
	daemonLog, err := os.ReadFile(c.daemonLogPath)
	if err != nil {
		t.Fatalf("read strongSwan daemon log: %v", err)
	}
	if strings.Contains(string(daemonLog), "local host is behind NAT") {
		t.Fatalf("strongSwan saw its own address translated on a path without NAT:\n%s", boundedDiagnosticText(string(daemonLog)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	listOutput, err := runDockerCommand(ctx, "exec", c.name, "swanctl", "--list-sas")
	cancel()
	if err != nil {
		t.Fatalf("list strongSwan SAs: %v", err)
	}
	if !strings.Contains(listOutput, "@ "+strongSwanAddress.String()+"[4500]") || !strings.Contains(listOutput, "@ "+peerAddress.String()+"[") {
		t.Fatalf("strongSwan IKE SA is not on the untranslated NAT-T addresses %s[4500] and %s:\n%s", strongSwanAddress, peerAddress, listOutput)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	stateOutput, err := runDockerCommand(ctx, "exec", c.name, "ip", "xfrm", "state", "list", "nokeys")
	cancel()
	if err != nil {
		t.Fatalf("list strongSwan XFRM states: %v", err)
	}
	var stateCount, encapsulatedCount int
	for line := range strings.SplitSeq(stateOutput, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "src "):
			stateCount++
			if line != "src "+strongSwanAddress.String()+" dst "+peerAddress.String() && line != "src "+peerAddress.String()+" dst "+strongSwanAddress.String() {
				t.Fatalf("strongSwan XFRM state is not between the untranslated container addresses: %q\n%s", line, stateOutput)
			}
		case strings.HasPrefix(line, "encap type espinudp ") && (strings.Contains(line, "sport 4500 ") || strings.Contains(line, "dport 4500 ")):
			encapsulatedCount++
		}
	}
	if stateCount < 2 || encapsulatedCount != stateCount {
		t.Fatalf("strongSwan did not install every ESP SA with UDP encapsulation (%d states, %d encapsulated):\n%s", stateCount, encapsulatedCount, stateOutput)
	}
}

func (c *strongSwanContainer) assertNoNATCapture(t *testing.T) {
	t.Helper()
	stats := c.assertNATTOnly(t)
	if stats.udp500NonIKESAInitPackets != 0 {
		t.Fatalf("packet capture observed %d messages other than IKE_SA_INIT on UDP 500: %+v\n%s", stats.udp500NonIKESAInitPackets, stats, c.captureDiagnostics())
	}
}

type noNATTopology struct {
	network    string
	peerBinary string
}

func newNoNATTopology(t *testing.T) *noNATTopology {
	t.Helper()
	requireStrongSwanInterop(t)
	topology := &noNATTopology{
		network:    dockerContainerName(t, "network"),
		peerBinary: buildNoNATPeerBinary(t),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	_, err := runDockerCommand(ctx, "network", "create", "--driver", "bridge", "--internal", topology.network)
	cancel()
	if err != nil {
		t.Fatalf("create docker network without NAT: %v", err)
	}
	t.Cleanup(func() {
		cleanupContext, cancelCleanup := context.WithTimeout(context.Background(), 20*time.Second)
		_, cleanupErr := runDockerCommand(cleanupContext, "network", "rm", topology.network)
		cancelCleanup()
		if cleanupErr != nil {
			t.Logf("remove docker network: %v", cleanupErr)
		}
	})
	return topology
}

func buildNoNATPeerBinary(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	architecture, err := runDockerCommand(ctx, "version", "--format", "{{.Server.Arch}}")
	cancel()
	if err != nil {
		t.Fatalf("read docker server architecture: %v", err)
	}
	goTool, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("find go tool: %v", err)
	}
	directory := t.TempDir()
	for _, path := range []string{filepath.Dir(directory), directory} {
		err = os.Chmod(path, 0o755)
		if err != nil {
			t.Fatalf("make peer binary directory traversable: %v", err)
		}
	}
	binaryPath := filepath.Join(directory, "ikev2.test")
	buildContext, cancelBuild := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancelBuild()
	command := exec.CommandContext(buildContext, goTool, "test", "-c", "-o", binaryPath, ".")
	command.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+strings.TrimSpace(architecture), "CGO_ENABLED=0")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("cross-compile the Go peer: %v\n%s", err, output)
	}
	return binaryPath
}

type noNATPeer struct {
	name           string
	stateDirectory string
	address        netip.Addr
	exited         chan noNATPeerExit
}

type noNATPeerExit struct {
	status string
	err    error
}

func (topology *noNATTopology) startPeer(t *testing.T, role string, remote netip.Addr) *noNATPeer {
	t.Helper()
	stateDirectory := t.TempDir()
	for _, path := range []string{filepath.Dir(stateDirectory), stateDirectory} {
		err := os.Chmod(path, 0o777)
		if err != nil {
			t.Fatalf("make peer state directory writable: %v", err)
		}
	}
	peer := &noNATPeer{
		name:           dockerContainerName(t, "peer-"+role),
		stateDirectory: stateDirectory,
		exited:         make(chan noNATPeerExit, 1),
	}
	arguments := []string{
		"run", "--detach",
		"--name", peer.name,
		"--network", topology.network,
		"--volume", topology.peerBinary + ":" + noNATPeerBinaryPath + ":ro",
		"--volume", stateDirectory + ":" + noNATPeerStateDirectory,
		"--env", noNATPeerRoleEnvironment + "=" + role,
		"--entrypoint", noNATPeerBinaryPath,
	}
	if remote.IsValid() {
		arguments = append(arguments, "--env", noNATPeerRemoteEnvironment+"="+remote.String())
	}
	if testLog := os.Getenv("IKEV2_TEST_LOG"); testLog != "" {
		arguments = append(arguments, "--env", "IKEV2_TEST_LOG="+testLog)
	}
	arguments = append(arguments, strongSwanImage, "-test.run", "^TestNoNATPeer$", "-test.v", "-test.count=1", "-test.timeout=3m")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, err := runDockerCommand(ctx, arguments...)
	cancel()
	t.Cleanup(func() {
		cleanupContext, cancelCleanup := context.WithTimeout(context.Background(), 20*time.Second)
		_, cleanupErr := runDockerCommand(cleanupContext, "rm", "--force", peer.name)
		cancelCleanup()
		if cleanupErr != nil && !strings.Contains(cleanupErr.Error(), "No such container") {
			t.Logf("remove Go peer container: %v", cleanupErr)
		}
	})
	if err != nil {
		t.Fatalf("start Go peer container: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("Go peer output:\n%s", peer.output())
		}
	})
	go func() {
		waitContext, cancelWait := context.WithTimeout(context.Background(), 4*time.Minute)
		status, waitErr := runDockerCommand(waitContext, "wait", peer.name)
		cancelWait()
		peer.exited <- noNATPeerExit{status: strings.TrimSpace(status), err: waitErr}
	}()
	peer.address = dockerNetworkAddress(t, peer.name, topology.network)
	return peer
}

func (p *noNATPeer) waitReady(t *testing.T) string {
	t.Helper()
	readyPath := filepath.Join(p.stateDirectory, noNATPeerReadyFile)
	timer := time.NewTimer(60 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		report, err := os.ReadFile(readyPath)
		if err == nil {
			return string(report)
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read Go peer ready state: %v", err)
		}
		select {
		case exit := <-p.exited:
			p.exited <- exit
			t.Fatalf("Go peer exited before it was ready (status %q, %v)", exit.status, exit.err)
		case <-timer.C:
			t.Fatal("time out waiting for the Go peer to become ready")
		case <-ticker.C:
		}
	}
}

func (p *noNATPeer) finish(t *testing.T) {
	t.Helper()
	err := os.WriteFile(filepath.Join(p.stateDirectory, noNATPeerReleaseFile), nil, 0o644)
	if err != nil {
		t.Fatalf("release Go peer: %v", err)
	}
	var exit noNATPeerExit
	select {
	case exit = <-p.exited:
	case <-time.After(30 * time.Second):
		t.Fatal("time out waiting for the Go peer to exit")
	}
	output := p.output()
	if exit.err != nil || exit.status != "0" || !strings.Contains(output, "--- PASS: TestNoNATPeer") {
		t.Fatalf("Go peer failed (status %q, %v)", exit.status, exit.err)
	}
	if os.Getenv("IKEV2_TEST_LOG") != "" {
		t.Logf("Go peer output:\n%s", output)
	}
}

func (p *noNATPeer) output() string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := runDockerCommand(ctx, "logs", p.name)
	if err != nil {
		return err.Error()
	}
	return output
}

func dockerNetworkAddress(t *testing.T, container string, network string) netip.Addr {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	output, err := runDockerCommand(ctx, "inspect", "--format", `{{(index .NetworkSettings.Networks "`+network+`").IPAddress}}`, container)
	cancel()
	if err != nil {
		t.Fatalf("read container address of %s: %v", container, err)
	}
	address, err := netip.ParseAddr(strings.TrimSpace(output))
	if err != nil {
		t.Fatalf("parse container address of %s: %v", container, err)
	}
	return address
}

func TestNoNATPeer(t *testing.T) {
	t.Parallel()
	role := os.Getenv(noNATPeerRoleEnvironment)
	if role == "" {
		t.Skip("runs only inside the no-NAT docker topology")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch role {
	case noNATPeerRoleClient:
		remote, err := netip.ParseAddr(os.Getenv(noNATPeerRemoteEnvironment))
		if err != nil {
			t.Fatalf("parse strongSwan address: %v", err)
		}
		runNoNATClientPeer(t, ctx, remote)
	case noNATPeerRoleServer:
		runNoNATServerPeer(t, ctx)
	default:
		t.Fatalf("unknown peer role %q", role)
	}
}

func runNoNATClientPeer(t *testing.T, ctx context.Context, remote netip.Addr) {
	configurations := make(chan ikev2.TunnelConfiguration, 1)
	client, err := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  ctx,
		Server:   M.SocksaddrFrom(remote, ikev2.IKEPort),
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(strongSwanInteropPSK),
		},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if err != nil {
		t.Fatalf("create IKEv2 client: %v", err)
	}
	t.Cleanup(func() {
		closeErr := client.Close()
		if closeErr != nil {
			t.Errorf("close IKEv2 client: %v", closeErr)
		}
	})
	err = client.Start()
	if err != nil {
		t.Fatalf("start IKEv2 client: %v", err)
	}
	configuration := waitForTunnelConfiguration(t, client, configurations, 30*time.Second)
	if !slices.Contains(configuration.Addresses, noNATClientAddress) || !slices.Contains(configuration.Routes, noNATServerAddress) {
		t.Fatalf("unexpected tunnel configuration from strongSwan: %+v", configuration)
	}
	echo := startNoNATPeerEcho(ctx, func(ctx context.Context) ([]byte, error) {
		return readClientDataPacket(ctx, client)
	}, func(packet []byte) error {
		return writeClientDataPacket(client, packet)
	})
	echo.probe(t, noNATClientAddress.Addr(), noNATServerAddress.Addr())
	status := client.Status()
	if status.Transport != ikev2.TransportUDPEncapsulation {
		t.Fatalf("expected the data plane on %s, got %s", ikev2.TransportUDPEncapsulation, status.Transport)
	}
	if status.RemoteAddress != netip.AddrPortFrom(remote, ikev2.NATTPort) {
		t.Fatalf("expected the client to float to %s, got %s", netip.AddrPortFrom(remote, ikev2.NATTPort), status.RemoteAddress)
	}
	if !status.LocalAddress.IsValid() || status.LocalAddress.Port() == ikev2.IKEPort {
		t.Fatalf("unexpected client local address %s", status.LocalAddress)
	}
	writeNoNATPeerReady(t, status.LocalAddress.Addr().String())
	waitNoNATPeerRelease(t, ctx)
	echo.finish(t)
}

func runNoNATServerPeer(t *testing.T, ctx context.Context) {
	var transport ikev2.ServerTransportOptions
	for _, listen := range []struct {
		port         uint16
		natTraversal bool
	}{
		{port: ikev2.IKEPort},
		{port: ikev2.NATTPort, natTraversal: true},
	} {
		packetConn, err := net.ListenPacket("udp4", M.SocksaddrFrom(netip.IPv4Unspecified(), listen.port).String())
		if err != nil {
			t.Fatalf("listen on UDP %d: %v", listen.port, err)
		}
		t.Cleanup(func() { _ = packetConn.Close() })
		transport.PacketConns = append(transport.PacketConns, ikev2.ServerPacketConn{Conn: packetConn, NATTraversal: listen.natTraversal})
	}
	server, err := ikev2.NewServer(ikev2.ServerOptions{
		Logger:           newTestLogger(t, "server"),
		Context:          ctx,
		LocalID:          "server.test",
		Authentication:   ikev2.ServerAuthenticationOptions{PresharedKey: []byte(strongSwanInteropPSK)},
		AddressPools:     []netip.Prefix{noNATClientAddress},
		Routes:           []netip.Prefix{noNATServerAddress},
		NewOutboundQueue: newTestOutboundQueue,
	})
	if err != nil {
		t.Fatalf("create IKEv2 server: %v", err)
	}
	t.Cleanup(func() {
		closeErr := server.Close()
		if closeErr != nil {
			t.Errorf("close IKEv2 server: %v", closeErr)
		}
	})
	err = server.Start(transport)
	if err != nil {
		t.Fatalf("start IKEv2 server: %v", err)
	}
	echo := startNoNATPeerEcho(ctx, func(ctx context.Context) ([]byte, error) {
		return readServerDataPacket(ctx, server)
	}, func(packet []byte) error {
		return writeServerDataPacket(server, packet)
	})
	writeNoNATPeerReady(t, "")
	var clientAddress netip.Addr
	select {
	case clientAddress = <-echo.requests:
	case <-ctx.Done():
		t.Fatal("time out waiting for strongSwan to send data through the tunnel")
	}
	if clientAddress != noNATClientAddress.Addr() {
		t.Fatalf("strongSwan sent data from %s, expected its assigned address %s", clientAddress, noNATClientAddress.Addr())
	}
	echo.probe(t, noNATServerAddress.Addr(), clientAddress)
	waitNoNATPeerRelease(t, ctx)
	echo.finish(t)
}

type noNATPeerEcho struct {
	write    func(packet []byte) error
	requests chan netip.Addr
	replies  chan []byte
	cancel   context.CancelFunc
	done     chan struct{}
	err      error
	answered int
}

func startNoNATPeerEcho(ctx context.Context, read func(ctx context.Context) ([]byte, error), write func(packet []byte) error) *noNATPeerEcho {
	readContext, cancel := context.WithCancel(ctx)
	echo := &noNATPeerEcho{
		write:    write,
		requests: make(chan netip.Addr, 16),
		replies:  make(chan []byte, 16),
		cancel:   cancel,
		done:     make(chan struct{}),
	}
	go echo.loop(readContext, read)
	return echo
}

func (e *noNATPeerEcho) loop(ctx context.Context, read func(ctx context.Context) ([]byte, error)) {
	defer close(e.done)
	for {
		packet, err := read(ctx)
		if err != nil {
			if ctx.Err() == nil {
				e.err = E.Cause(err, "read tunnel packet")
			}
			return
		}
		message, _, _, err := parseICMPEchoPacket(packet)
		if err != nil {
			e.err = E.Cause(err, "parse tunnel packet")
			return
		}
		if message.reply {
			select {
			case e.replies <- packet:
			default:
			}
			continue
		}
		err = e.write(buildICMPEchoReplyBytes(packet))
		if err != nil {
			e.err = E.Cause(err, "answer echo request from ", message.sourceAddress)
			return
		}
		e.answered++
		select {
		case e.requests <- message.sourceAddress:
		default:
		}
	}
}

func (e *noNATPeerEcho) probe(t *testing.T, source netip.Addr, destination netip.Addr) {
	t.Helper()
	request := buildICMPEchoRequest(t, source, destination, 0x4e41, 1, []byte("sing-ikev2-no-nat"))
	err := e.write(request)
	if err != nil {
		t.Fatalf("write echo request to %s: %v", destination, err)
	}
	select {
	case reply := <-e.replies:
		err = validateICMPEchoReply(request, reply)
		if err != nil {
			t.Fatalf("validate echo reply from %s: %v", destination, err)
		}
	case <-e.done:
		t.Fatalf("tunnel reader stopped before the echo reply from %s: %v", destination, e.err)
	case <-time.After(15 * time.Second):
		t.Fatalf("time out waiting for the echo reply from %s", destination)
	}
}

func (e *noNATPeerEcho) finish(t *testing.T) {
	t.Helper()
	e.cancel()
	<-e.done
	if e.err != nil {
		t.Fatal(e.err)
	}
	if e.answered == 0 {
		t.Fatal("strongSwan sent no echo request through the tunnel")
	}
}

func writeNoNATPeerReady(t *testing.T, report string) {
	t.Helper()
	readyPath := filepath.Join(noNATPeerStateDirectory, noNATPeerReadyFile)
	err := os.WriteFile(readyPath+".tmp", []byte(report), 0o644)
	if err != nil {
		t.Fatalf("write ready state: %v", err)
	}
	err = os.Rename(readyPath+".tmp", readyPath)
	if err != nil {
		t.Fatalf("publish ready state: %v", err)
	}
}

func waitNoNATPeerRelease(t *testing.T, ctx context.Context) {
	t.Helper()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		_, err := os.Stat(filepath.Join(noNATPeerStateDirectory, noNATPeerReleaseFile))
		if err == nil {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("time out waiting for the host to release the peer")
		case <-ticker.C:
		}
	}
}
