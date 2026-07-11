package test

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type clientLifecycleOptions struct {
	timing                 ikev2.TimingOptions
	observer               *clientPacketObserver
	incomingPacketHeadroom func() int
	clientAddress          netip.Addr
	serverAddress          netip.Addr
	ikeProposal            string
	espProposal            string
	wrapPacketConn         func(net.PacketConn) net.PacketConn
	postQuantum            bool
	mobike                 bool
}

type clientLifecycleEnvironment struct {
	client              *ikev2.Client
	server              *strongSwanContainer
	ctx                 context.Context
	configurationEvents <-chan ikev2.TunnelConfiguration
	configuration       ikev2.TunnelConfiguration
	clientAddress       netip.Addr
	serverAddress       netip.Addr
}

type clientObservedPacket struct {
	ikePacket fragmentationCaptureIKEPacket
	outgoing  bool
	dropped   bool
}

type clientPacketObserver struct {
	access       sync.Mutex
	packets      []clientObservedPacket
	blackhole    bool
	dropExchange uint8
	dropOutgoing bool
	dropped      bool
}

func (o *clientPacketObserver) observe(packet []byte, port uint16, outgoing bool) bool {
	o.access.Lock()
	defer o.access.Unlock()
	dropped := o.blackhole
	ikePacket, parsed, parseError := parseFragmentationDatagram(packet, port == ikev2.NATTPort)
	if parsed && parseError == nil {
		if !o.dropped && o.dropExchange == ikePacket.exchangeType &&
			outgoing == o.dropOutgoing && ikePacket.response() {
			dropped = true
			o.dropped = true
		}
		o.packets = append(o.packets, clientObservedPacket{
			ikePacket: ikePacket,
			outgoing:  outgoing,
			dropped:   dropped,
		})
	}
	return dropped
}

func (o *clientPacketObserver) snapshot() []clientObservedPacket {
	o.access.Lock()
	defer o.access.Unlock()
	return append([]clientObservedPacket(nil), o.packets...)
}

func (o *clientPacketObserver) setBlackhole(enabled bool) {
	o.access.Lock()
	o.blackhole = enabled
	o.access.Unlock()
}

type clientLifecycleDialer struct {
	N.Dialer
	ikeAddress     netip.AddrPort
	nattAddress    netip.AddrPort
	observer       *clientPacketObserver
	wrapPacketConn func(net.PacketConn) net.PacketConn
}

func (d *clientLifecycleDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network != N.NetworkUDP {
		return d.Dialer.DialContext(ctx, network, destination)
	}
	packetConn, listenError := d.ListenPacket(ctx, destination)
	if listenError != nil {
		return nil, listenError
	}
	return bufio.NewBindPacketConn(packetConn, destination.UDPAddr()), nil
}

func (d *clientLifecycleDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, listenError := d.Dialer.ListenPacket(ctx, destination)
	if listenError != nil {
		return nil, listenError
	}
	var mapped net.PacketConn = &clientLifecyclePacketConn{PacketConn: conn, dialer: d}
	if d.wrapPacketConn != nil {
		mapped = d.wrapPacketConn(mapped)
	}
	return mapped, nil
}

type clientLifecyclePacketConn struct {
	net.PacketConn
	dialer *clientLifecycleDialer
}

func (c *clientLifecyclePacketConn) ReadFrom(packet []byte) (int, net.Addr, error) {
	for {
		n, source, readError := c.PacketConn.ReadFrom(packet)
		if readError != nil {
			return n, source, readError
		}
		address := M.SocksaddrFromNet(source).Unwrap()
		switch address.AddrPort() {
		case c.dialer.ikeAddress:
			address.Port = ikev2.IKEPort
		case c.dialer.nattAddress:
			address.Port = ikev2.NATTPort
		default:
			continue
		}
		if c.dialer.observer != nil && c.dialer.observer.observe(packet[:n], address.Port, false) {
			continue
		}
		return n, address.UDPAddr(), nil
	}
}

func (c *clientLifecyclePacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	address := M.SocksaddrFromNet(destination).Unwrap()
	if c.dialer.observer != nil && c.dialer.observer.observe(packet, address.Port, true) {
		return len(packet), nil
	}
	var mapped netip.AddrPort
	switch address.Port {
	case ikev2.IKEPort:
		mapped = c.dialer.ikeAddress
	case ikev2.NATTPort:
		mapped = c.dialer.nattAddress
	default:
		return 0, E.New("unexpected IKEv2 destination port: ", address.Port)
	}
	return c.PacketConn.WriteTo(packet, net.UDPAddrFromAddrPort(mapped))
}

func (c *clientLifecyclePacketConn) Upstream() any {
	return c.PacketConn
}

func startClientLifecycleEnvironment(t *testing.T, options clientLifecycleOptions) clientLifecycleEnvironment {
	t.Helper()
	if options.postQuantum {
		requireStrongSwanPostQuantumInterop(t)
	}
	if !options.clientAddress.IsValid() {
		options.clientAddress = netip.MustParseAddr("10.150.0.2")
	}
	if !options.serverAddress.IsValid() {
		options.serverAddress = netip.MustParseAddr("10.150.0.1")
	}
	containerOptions := strongSwanContainerOptions{
		NameSuffix:   "client-lifecycle",
		TemplateName: "client-lifecycle-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: options.serverAddress.String() + "/32",
			AddressPool:          options.clientAddress.String() + "/32",
			PresharedKey:         strongSwanInteropPSK,
			KeyExchange:          options.ikeProposal,
			ESPProposal:          options.espProposal,
			MOBIKE:               options.mobike,
		},
		InnerAddress:        options.serverAddress.String() + "/32",
		PublishDynamicPorts: true,
		PostQuantum:         options.postQuantum,
	}
	if options.observer != nil && options.observer.dropOutgoing && options.observer.dropExchange != 0 {
		containerOptions.RetransmitTimeout = time.Second
	}
	server := startStrongSwanContainer(t, containerOptions)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	configurations := make(chan ikev2.TunnelConfiguration, 8)
	var postQuantum ikev2.PostQuantumKeyExchangeMode
	if options.postQuantum {
		postQuantum = ikev2.PostQuantumKeyExchangeRequired
	}
	client, createError := ikev2.NewClient(ikev2.ClientOptions{
		Context:  ctx,
		Timing:   options.timing,
		Logger:   newTestLogger(t, "client"),
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(strongSwanInteropPSK),
		},
		IncomingPacketHeadroom: options.incomingPacketHeadroom,
		PostQuantum:            postQuantum,
		Dialer: &clientLifecycleDialer{
			Dialer:         N.SystemDialer,
			ikeAddress:     server.ikeAddress,
			nattAddress:    server.nattAddress,
			observer:       options.observer,
			wrapPacketConn: options.wrapPacketConn,
		},
		OnTunnelConfiguration: recordTunnelConfigurations(configurations),
	})
	if createError != nil {
		t.Fatalf("create IKEv2 lifecycle client: %v", createError)
	}
	t.Cleanup(func() {
		closeError := client.Close()
		if closeError != nil {
			t.Errorf("close IKEv2 lifecycle client: %v", closeError)
		}
	})
	startError := client.Start()
	if startError != nil {
		t.Fatalf("start IKEv2 lifecycle client: %v", startError)
	}
	configuration := waitForTunnelConfiguration(t, client, configurations, 15*time.Second)
	server.waitForInstalledChild(t)
	return clientLifecycleEnvironment{
		client:              client,
		server:              server,
		ctx:                 ctx,
		configurationEvents: configurations,
		configuration:       configuration,
		clientAddress:       options.clientAddress,
		serverAddress:       options.serverAddress,
	}
}

func waitClientLifecycleRekey(t *testing.T, environment clientLifecycleEnvironment, initial rekeySASnapshot, ike bool) rekeySASnapshot {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var lastError error
	for sequence := 1; time.Now().Before(deadline); sequence++ {
		exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, sequence)
		evidence, readError := readClientLifecycleSASnapshot(environment.server)
		lastError = readError
		if readError == nil {
			changed := evidence.snapshot.child != initial.child
			if ike {
				changed = evidence.snapshot.ike != initial.ike
				if changed && evidence.snapshot.child != initial.child {
					t.Fatal("IKE rekey replaced the established Child SA")
				}
			} else if changed && evidence.snapshot.ike != initial.ike {
				t.Fatal("Child rekey replaced the established IKE SA")
			}
			if changed {
				waitForSingleRekeySASnapshotEvidence(t, environment.server, func(snapshot rekeySASnapshot) bool {
					return snapshot == evidence.snapshot
				})
				waitForRekeyXFRMStateEvidence(t, environment.server, evidence.snapshot.child)
				exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, sequence+1)
				if ike {
					probeRekey := startStrongSwanRekey(t, environment.server, "--child", strongSwanConnection)
					t.Cleanup(probeRekey.cancel)
					probeRekey.wait(t)
					probe := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(snapshot rekeySASnapshot) bool {
						return snapshot.ike == evidence.snapshot.ike && snapshot.child != evidence.snapshot.child
					})
					waitForRekeyXFRMStateEvidence(t, environment.server, probe.snapshot.child)
					exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, sequence+2)
				}
				select {
				case <-environment.configurationEvents:
					t.Fatal("client reestablished instead of rekeying in place")
				default:
				}
				return evidence.snapshot
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("strongSwan SA did not rekey while exchanging inner traffic: %v", lastError)
	return rekeySASnapshot{}
}

var clientRetiredSABlock = regexp.MustCompile(`\S+\s*\{[^{}]*\bstate=DELET(?:ING|ED)\b[^{}]*\}`)

func readClientLifecycleSASnapshot(server *strongSwanContainer) (rekeySASnapshotEvidence, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	output, listError := runDockerCommand(ctx, "exec", server.name, "swanctl", "--list-sas", "--raw")
	if listError != nil {
		return rekeySASnapshotEvidence{}, listError
	}
	snapshot, parseError := parseSingleRekeySASnapshot(clientRetiredSABlock.ReplaceAllString(output, ""))
	if parseError != nil {
		return rekeySASnapshotEvidence{}, parseError
	}
	return rekeySASnapshotEvidence{snapshot: snapshot, raw: output}, nil
}

func TestClientInitiatedRekey(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name         string
		ike          bool
		dropExchange uint8
		postQuantum  bool
		ikeProposal  string
		espProposal  string
	}{
		{name: "child_cbc", ikeProposal: "aes128-sha256-modp2048", espProposal: "aes128-sha256"},
		{name: "child_pfs", espProposal: "aes128gcm16-curve25519"},
		{name: "ike_cbc", ike: true, ikeProposal: "aes128-sha256-modp2048", espProposal: "aes128-sha256"},
		{name: "child_lost_response", dropExchange: rekeyExchangeCreateChildSA},
		{name: "ike_lost_response", ike: true, dropExchange: rekeyExchangeCreateChildSA},
		{name: "ike_post_quantum_lost_followup", ike: true, postQuantum: true, dropExchange: postQuantumFollowupExchangeType, ikeProposal: "aes128gcm16-prfsha256-curve25519-ke1_mlkem768"},
		{name: "child_post_quantum_lost_followup", postQuantum: true, dropExchange: postQuantumFollowupExchangeType, ikeProposal: "aes128gcm16-prfsha256-curve25519-ke1_mlkem768", espProposal: "aes128gcm16-curve25519-ke1_mlkem768"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			var timing ikev2.TimingOptions
			var observer *clientPacketObserver
			if scenario.dropExchange != 0 {
				observer = &clientPacketObserver{dropExchange: scenario.dropExchange}
				timing.RetransmissionDelays = []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, time.Second}
			}
			lifetime := ikev2.LifetimeOptions{Soft: 6 * time.Second, Hard: 25 * time.Second}
			if scenario.ike {
				timing.IKESALifetime = lifetime
			} else {
				timing.ChildSALifetime = lifetime
			}
			environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{
				timing:      timing,
				observer:    observer,
				ikeProposal: scenario.ikeProposal,
				espProposal: scenario.espProposal,
				postQuantum: scenario.postQuantum,
			})
			initial := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(rekeySASnapshot) bool { return true })
			waitClientLifecycleRekey(t, environment, initial.snapshot, scenario.ike)
			if scenario.dropExchange != 0 {
				assertClientResponseRetransmission(t, observer.snapshot(), scenario.dropExchange, false)
			}
		})
	}
}

func TestClientPeerIKERekey(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name         string
		dropExchange uint8
		postQuantum  bool
	}{
		{name: "lost_create_response", dropExchange: rekeyExchangeCreateChildSA},
		{name: "lost_delete_response", dropExchange: rekeyExchangeInformational},
		{name: "post_quantum_lost_followup", postQuantum: true, dropExchange: postQuantumFollowupExchangeType},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			observer := &clientPacketObserver{dropExchange: scenario.dropExchange, dropOutgoing: true}
			options := clientLifecycleOptions{observer: observer, postQuantum: scenario.postQuantum}
			if scenario.postQuantum {
				options.ikeProposal = "aes128gcm16-prfsha256-curve25519-ke1_mlkem768"
			}
			environment := startClientLifecycleEnvironment(t, options)
			initial := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(rekeySASnapshot) bool { return true })
			rekey := startStrongSwanRekey(t, environment.server, "--ike", "interop-server")
			waitClientLifecycleRekey(t, environment, initial.snapshot, true)
			rekey.wait(t)
			if scenario.dropExchange != 0 {
				deadline := time.Now().Add(6 * time.Second)
				for !clientObservedResponseRetransmission(observer.snapshot(), scenario.dropExchange, true) && time.Now().Before(deadline) {
					exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 100)
					time.Sleep(50 * time.Millisecond)
				}
				assertClientResponseRetransmission(t, observer.snapshot(), scenario.dropExchange, true)
			}
		})
	}
}

func TestClientDPDRetransmission(t *testing.T) {
	t.Parallel()
	observer := &clientPacketObserver{dropExchange: rekeyExchangeInformational}
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{
		timing: ikev2.TimingOptions{
			DPDInterval:          400 * time.Millisecond,
			RetransmissionDelays: []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, time.Second},
		},
		observer: observer,
	})
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		packets := observer.snapshot()
		var dropped *clientObservedPacket
		for index := range packets {
			packet := &packets[index]
			if packet.dropped && packet.ikePacket.exchangeType == rekeyExchangeInformational {
				dropped = packet
			}
			if dropped != nil && !packet.dropped && !packet.outgoing && packet.ikePacket.response() &&
				packet.ikePacket.key() == dropped.ikePacket.key() {
				assertClientResponseRetransmission(t, packets, rekeyExchangeInformational, false)
				exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("client did not retransmit its DPD request and receive the cached strongSwan response")
}

func TestClientDPDBlackholeRecovery(t *testing.T) {
	t.Parallel()
	observer := &clientPacketObserver{}
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{
		timing: ikev2.TimingOptions{
			DPDInterval:          300 * time.Millisecond,
			RetransmissionDelays: []time.Duration{150 * time.Millisecond, 300 * time.Millisecond, 500 * time.Millisecond},
		},
		observer: observer,
	})
	exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
	observer.setBlackhole(true)
	deadline := time.Now().Add(6 * time.Second)
	for environment.client.Ready() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if environment.client.Ready() {
		t.Fatal("client kept a silently blackholed UDP tunnel ready")
	}
	observer.setBlackhole(false)
	waitForTunnelConfiguration(t, environment.client, environment.configurationEvents, 12*time.Second)
	exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 2)
}

func TestClientDPDPeerIKERekey(t *testing.T) {
	t.Parallel()
	observer := &clientPacketObserver{dropExchange: rekeyExchangeInformational}
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{
		timing: ikev2.TimingOptions{
			DPDInterval:          400 * time.Millisecond,
			RetransmissionDelays: []time.Duration{time.Second, time.Second},
		},
		observer: observer,
	})
	initial := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(rekeySASnapshot) bool { return true })
	deadline := time.Now().Add(5 * time.Second)
	var droppedResponse *clientObservedPacket
	for droppedResponse == nil && time.Now().Before(deadline) {
		for _, packet := range observer.snapshot() {
			if packet.dropped && !packet.outgoing && packet.ikePacket.response() && packet.ikePacket.exchangeType == rekeyExchangeInformational {
				droppedResponse = &packet
				break
			}
		}
		if droppedResponse == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if droppedResponse == nil {
		t.Fatal("client did not start DPD before peer IKE rekey")
	}
	oldDPDExpiry := time.Now().Add(2500 * time.Millisecond)
	rekey := startStrongSwanRekey(t, environment.server, "--ike", "interop-server")
	waitClientLifecycleRekey(t, environment, initial.snapshot, true)
	rekey.wait(t)
	for sequence := 200; time.Now().Before(oldDPDExpiry); sequence++ {
		exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, sequence)
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case <-environment.configurationEvents:
		t.Fatal("old IKE SA DPD closed its successor")
	default:
	}
}

func TestClientReconnectsAfterTunnelConfigurationFailure(t *testing.T) {
	t.Parallel()
	clientAddress := netip.MustParseAddr("10.162.0.2")
	serverAddress := netip.MustParseAddr("10.162.0.1")
	server := startStrongSwanContainer(t, strongSwanContainerOptions{
		NameSuffix:   "configuration-failure",
		TemplateName: "client-lifecycle-server.conf.tmpl",
		TemplateData: strongSwanTemplateData{
			LocalTrafficSelector: serverAddress.String() + "/32",
			AddressPool:          clientAddress.String() + "/32",
			PresharedKey:         strongSwanInteropPSK,
			Unique:               "never",
		},
		InnerAddress:        serverAddress.String() + "/32",
		PublishDynamicPorts: true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	readyWhenApplied := make(chan bool, 8)
	var configurationRejected atomic.Bool
	var client *ikev2.Client
	client, createError := ikev2.NewClient(ikev2.ClientOptions{
		Logger:   newTestLogger(t, "client"),
		Context:  ctx,
		Server:   M.ParseSocksaddrHostPort("127.0.0.1", 0),
		LocalID:  "client.test",
		RemoteID: "server.test",
		Authentication: ikev2.ClientAuthenticationOptions{
			PresharedKey: []byte(strongSwanInteropPSK),
		},
		Dialer: &clientLifecycleDialer{
			Dialer:      N.SystemDialer,
			ikeAddress:  server.ikeAddress,
			nattAddress: server.nattAddress,
		},
		OnTunnelConfiguration: func(ikev2.TunnelConfiguration) error {
			readyWhenApplied <- client.Ready()
			if !configurationRejected.Swap(true) {
				return E.New("tunnel device is unavailable")
			}
			return nil
		},
	})
	if createError != nil {
		t.Fatalf("create IKEv2 client: %v", createError)
	}
	t.Cleanup(func() {
		closeError := client.Close()
		if closeError != nil {
			t.Errorf("close IKEv2 client: %v", closeError)
		}
	})
	startError := client.Start()
	if startError != nil {
		t.Fatalf("start IKEv2 client: %v", startError)
	}
	for _, attempt := range []string{"rejected", "reestablished"} {
		select {
		case ready := <-readyWhenApplied:
			if ready {
				t.Fatalf("client was ready before its %s tunnel configuration was applied", attempt)
			}
		case <-ctx.Done():
			t.Fatalf("wait for the %s tunnel configuration: %v", attempt, ctx.Err())
		}
	}
	readyError := client.WaitReady(ctx)
	if readyError != nil {
		t.Fatalf("wait for the reestablished tunnel: %v", readyError)
	}
	server.waitForInstalledChild(t)
	exchangeClientEcho(t, client, ctx, clientAddress, serverAddress, 1)
}

func TestClientRekeyHardLifetimeRecovery(t *testing.T) {
	t.Parallel()
	for _, ike := range []bool{false, true} {
		name := "child"
		if ike {
			name = "ike"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			observer := &clientPacketObserver{}
			timing := ikev2.TimingOptions{RetransmissionDelays: []time.Duration{8 * time.Second}}
			lifetime := ikev2.LifetimeOptions{Soft: time.Second, Hard: 2 * time.Second}
			if ike {
				timing.IKESALifetime = lifetime
			} else {
				timing.ChildSALifetime = lifetime
			}
			environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{timing: timing, observer: observer})
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
			observer.setBlackhole(true)
			deadline := time.Now().Add(5 * time.Second)
			for environment.client.Ready() && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if environment.client.Ready() {
				t.Fatal("client kept an expired SA ready while its rekey request was waiting for retransmission")
			}
			var rekeyStarted bool
			for _, packet := range observer.snapshot() {
				if packet.dropped && packet.outgoing && !packet.ikePacket.response() && packet.ikePacket.exchangeType == rekeyExchangeCreateChildSA {
					rekeyStarted = true
					break
				}
			}
			if !rekeyStarted {
				t.Fatal("client expired the SA without first attempting its soft-lifetime rekey")
			}
			observer.setBlackhole(false)
			waitForTunnelConfiguration(t, environment.client, environment.configurationEvents, 5*time.Second)
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 2)
		})
	}
}

func TestClientInboundESPDefersDPD(t *testing.T) {
	t.Parallel()
	observer := &clientPacketObserver{}
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{
		timing: ikev2.TimingOptions{
			DPDInterval:          700 * time.Millisecond,
			RetransmissionDelays: []time.Duration{200 * time.Millisecond, 400 * time.Millisecond, time.Second},
		},
		observer: observer,
	})
	const packetCount = 12
	pingContext, cancelPing := context.WithTimeout(environment.ctx, 5*time.Second)
	t.Cleanup(cancelPing)
	pingDone := make(chan struct{})
	go func() {
		defer close(pingDone)
		_, _ = runDockerCommand(pingContext, "exec", environment.server.name,
			"ping", "-n", "-c", strconv.Itoa(packetCount), "-i", "0.15", "-W", "1",
			"-I", environment.serverAddress.String(), environment.clientAddress.String())
	}()
	t.Cleanup(func() {
		cancelPing()
		<-pingDone
	})
	var firstPacketRecord int
	for sequence := range packetCount {
		packet, readError := readClientDataPacket(pingContext, environment.client)
		if readError != nil {
			t.Fatalf("receive kernel-generated inbound ESP traffic: %v", readError)
		}
		echo, _, _, parseError := parseICMPEchoPacket(packet)
		if parseError != nil || echo.reply || echo.sourceAddress != environment.serverAddress || echo.destinationAddress != environment.clientAddress {
			t.Fatalf("unexpected inbound kernel echo request: %+v, %v", echo, parseError)
		}
		if sequence == 0 {
			firstPacketRecord = len(observer.snapshot())
		}
	}
	packets := observer.snapshot()
	for _, packet := range packets[firstPacketRecord:] {
		if packet.outgoing && !packet.ikePacket.response() && packet.ikePacket.exchangeType == rekeyExchangeInformational {
			t.Fatal("client sent active DPD while authenticated inbound ESP kept the peer alive")
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, packet := range observer.snapshot()[len(packets):] {
			if !packet.outgoing && packet.ikePacket.response() && packet.ikePacket.exchangeType == rekeyExchangeInformational {
				exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("client did not resume DPD after authenticated inbound traffic stopped")
}

func assertClientResponseRetransmission(t *testing.T, packets []clientObservedPacket, exchange uint8, outgoing bool) {
	t.Helper()
	if !clientObservedResponseRetransmission(packets, exchange, outgoing) {
		t.Fatal("did not observe the dropped encrypted response being retransmitted unchanged")
	}
}

func clientObservedResponseRetransmission(packets []clientObservedPacket, exchange uint8, outgoing bool) bool {
	var dropped *clientObservedPacket
	for index := range packets {
		packet := &packets[index]
		if packet.ikePacket.exchangeType != exchange || !packet.ikePacket.response() || packet.outgoing != outgoing {
			continue
		}
		if packet.dropped {
			dropped = packet
			continue
		}
		if dropped != nil && packet.ikePacket.key() == dropped.ikePacket.key() {
			return bytes.Equal(packet.ikePacket.raw, dropped.ikePacket.raw)
		}
	}
	return false
}

var (
	_ N.Dialer       = (*clientLifecycleDialer)(nil)
	_ net.PacketConn = (*clientLifecyclePacketConn)(nil)
)
