package test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const lifetimeTrafficBurstCount = 20

const lifetimeExchangeIKEAuth = 35

func waitForLifetimeSASnapshotWithTraffic(
	t *testing.T,
	environment focusedRekeyEnvironment,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	identifier uint16,
	timeout time.Duration,
	accept func(rekeySASnapshot) bool,
) rekeySASnapshotEvidence {
	t.Helper()
	deadline := time.Now().Add(timeout)
	sequence := uint16(1)
	var lastError error
	for time.Now().Before(deadline) {
		exerciseLifetimeTrafficBurst(
			t,
			environment,
			clientAddress,
			serverAddress,
			identifier,
			&sequence,
		)
		evidence, readError := readLifetimeSASnapshot(environment.client)
		if readError == nil && accept(evidence.snapshot) {
			return evidence
		}
		if readError != nil {
			lastError = readError
		} else {
			lastError = E.New("last lifetime SA snapshot did not match the expected transition")
		}
	}
	t.Fatalf("wait for lifetime SA transition with continuous bidirectional traffic: %v", lastError)
	return rekeySASnapshotEvidence{}
}

func exerciseLifetimeTrafficFor(
	t *testing.T,
	environment focusedRekeyEnvironment,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	identifier uint16,
	duration time.Duration,
) {
	t.Helper()
	deadline := time.Now().Add(duration)
	sequence := uint16(1)
	for time.Now().Before(deadline) {
		exerciseLifetimeTrafficBurst(
			t,
			environment,
			clientAddress,
			serverAddress,
			identifier,
			&sequence,
		)
	}
}

func exerciseLifetimeTrafficBurst(
	t *testing.T,
	environment focusedRekeyEnvironment,
	clientAddress netip.Addr,
	serverAddress netip.Addr,
	identifier uint16,
	sequence *uint16,
) {
	t.Helper()
	clientPing := startRekeyPingBurst(t, environment.client, clientAddress, serverAddress, lifetimeTrafficBurstCount)
	for range lifetimeTrafficBurstCount {
		environment.pump.exchangeServerEcho(t, identifier, *sequence)
		*sequence = *sequence + 1
		time.Sleep(15 * time.Millisecond)
	}
	clientPing.wait(t)
	environment.pump.assertHealthy(t)
}

func readLifetimeSASnapshot(client *strongSwanContainer) (rekeySASnapshotEvidence, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	output, listError := runDockerCommand(ctx, "exec", client.name, "swanctl", "--list-sas", "--raw")
	cancel()
	if listError != nil {
		return rekeySASnapshotEvidence{}, listError
	}
	snapshot, parseError := parseSingleRekeySASnapshot(output)
	if parseError != nil {
		return rekeySASnapshotEvidence{}, parseError
	}
	return rekeySASnapshotEvidence{snapshot: snapshot, raw: output}, nil
}

func readLifetimeXFRMPolicy(t *testing.T, client *strongSwanContainer) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	output, listError := runDockerCommand(ctx, "exec", client.name, "ip", "-s", "xfrm", "policy")
	cancel()
	if listError != nil {
		t.Fatalf("list lifetime strongSwan XFRM policy: %v", listError)
	}
	if !hasXFRMTunnelPolicy(output) {
		t.Fatal("lifetime strongSwan XFRM policy has no tunnel selector")
	}
	return output
}

func assertLifetimeXFRMUnchanged(
	t *testing.T,
	initialState string,
	finalState string,
	initialPolicy string,
	finalPolicy string,
) {
	t.Helper()
	initialStateCanonical := canonicalLifetimeXFRM(initialState)
	finalStateCanonical := canonicalLifetimeXFRM(finalState)
	if initialStateCanonical != finalStateCanonical {
		initialDigest := sha256.Sum256([]byte(initialStateCanonical))
		finalDigest := sha256.Sum256([]byte(finalStateCanonical))
		t.Fatalf("IKE lifetime rekey changed the installed Child XFRM state configuration: %x != %x", initialDigest, finalDigest)
	}
	initialPolicyCanonical := canonicalLifetimeXFRM(initialPolicy)
	finalPolicyCanonical := canonicalLifetimeXFRM(finalPolicy)
	if initialPolicyCanonical != finalPolicyCanonical {
		initialDigest := sha256.Sum256([]byte(initialPolicyCanonical))
		finalDigest := sha256.Sum256([]byte(finalPolicyCanonical))
		t.Fatalf("IKE lifetime rekey changed the installed Child XFRM policy configuration: %x != %x", initialDigest, finalDigest)
	}
}

func canonicalLifetimeXFRM(output string) string {
	blocks := make([]string, 0, 4)
	var current strings.Builder
	dynamicLinesRemaining := 0
	replayESNContext := false
	for line := range strings.Lines(strings.TrimSpace(output)) {
		normalized := strings.Join(strings.Fields(line), " ")
		if normalized == "" {
			continue
		}
		if dynamicLinesRemaining != 0 {
			dynamicLinesRemaining--
			continue
		}
		if replayESNContext {
			if strings.HasPrefix(normalized, "seq-hi ") || strings.HasPrefix(normalized, "replay_window ") ||
				lifetimeXFRMReplayBitmapLine(normalized) {
				continue
			}
			replayESNContext = false
		}
		switch {
		case normalized == "lifetime current:":
			dynamicLinesRemaining = 2
			continue
		case normalized == "stats:":
			dynamicLinesRemaining = 1
			continue
		case strings.HasPrefix(normalized, "lastused "):
			continue
		case strings.HasPrefix(normalized, "anti-replay context:"):
			continue
		case normalized == "anti-replay esn context:":
			replayESNContext = true
			continue
		}
		normalized = canonicalLifetimeXFRMLine(normalized)
		if strings.HasPrefix(normalized, "src ") && current.Len() != 0 {
			blocks = append(blocks, strings.TrimSpace(current.String()))
			current.Reset()
		}
		current.WriteString(normalized)
		current.WriteByte('\n')
	}
	if current.Len() != 0 {
		blocks = append(blocks, strings.TrimSpace(current.String()))
	}
	slices.Sort(blocks)
	return strings.Join(blocks, "\n\n")
}

func canonicalLifetimeXFRMLine(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 || fields[0] != "replay-window" {
		return line
	}
	filtered := make([]string, 0, len(fields))
	for fieldIndex := 0; fieldIndex < len(fields); fieldIndex++ {
		if fields[fieldIndex] == "seq" && fieldIndex+1 < len(fields) {
			fieldIndex++
			continue
		}
		filtered = append(filtered, fields[fieldIndex])
	}
	return strings.Join(filtered, " ")
}

func lifetimeXFRMReplayBitmapLine(line string) bool {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	for fieldIndex := range fields {
		if len(fields[fieldIndex]) != 8 {
			return false
		}
		_, parseError := strconv.ParseUint(fields[fieldIndex], 16, 32)
		if parseError != nil {
			return false
		}
	}
	return true
}

func loadLifetimeXFRMStateIdentity(t *testing.T, client *strongSwanContainer) []rekeyXFRMState {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	command := exec.CommandContext(ctx, "docker", "exec", client.name, "ip", "xfrm", "state")
	output, commandError := command.Output()
	cancel()
	if commandError != nil {
		t.Fatalf("read lifetime strongSwan XFRM state identity: %v", commandError)
	}
	states, parseError := parseRekeyXFRMStates(output)
	if parseError != nil {
		t.Fatalf("parse lifetime strongSwan XFRM state identity: %v", parseError)
	}
	if len(states) != 2 {
		t.Fatalf("lifetime strongSwan XFRM identity has %d states, expected two", len(states))
	}
	slices.SortFunc(states, func(left rekeyXFRMState, right rekeyXFRMState) int {
		return cmp.Compare(left.spi, right.spi)
	})
	return states
}

func assertLifetimeXFRMStateIdentityUnchanged(
	t *testing.T,
	initial []rekeyXFRMState,
	final []rekeyXFRMState,
) {
	t.Helper()
	if len(initial) != 2 || len(final) != 2 {
		t.Fatalf("IKE lifetime XFRM identity comparison requires two states: %d/%d", len(initial), len(final))
	}
	for stateIndex := range initial {
		if !sameLifetimeXFRMStateIdentity(initial[stateIndex], final[stateIndex]) {
			t.Fatalf(
				"IKE lifetime rekey changed XFRM state identity at SPI %08x/%08x",
				initial[stateIndex].spi,
				final[stateIndex].spi,
			)
		}
	}
}

func sameLifetimeXFRMStateIdentity(left rekeyXFRMState, right rekeyXFRMState) bool {
	return left.source == right.source && left.destination == right.destination && left.spi == right.spi &&
		left.reqid == right.reqid && left.mode == right.mode && left.replayWindow == right.replayWindow &&
		left.aeadName == right.aeadName && bytes.Equal(left.aeadKey, right.aeadKey) &&
		left.aeadICVBits == right.aeadICVBits && left.encryptionName == right.encryptionName &&
		bytes.Equal(left.encryptionKey, right.encryptionKey) && left.integrityName == right.integrityName &&
		bytes.Equal(left.integrityKey, right.integrityKey) &&
		left.integrityTruncation == right.integrityTruncation && left.encapType == right.encapType &&
		left.encapSource == right.encapSource && left.encapDest == right.encapDest &&
		left.encapAddress == right.encapAddress
}

func assertLifetimeStrongSwanInitiatorRole(t *testing.T, output string, expected bool) {
	t.Helper()
	values := rekeyRawFieldValues(output, "initiator")
	if expected {
		if len(values) != 1 || values[0] != "yes" {
			t.Fatalf("strongSwan is not the expected IKE SA initiator: %v", values)
		}
		return
	}
	if len(values) != 0 {
		t.Fatalf("strongSwan unexpectedly remained the IKE SA initiator: %v", values)
	}
}

func assertLifetimeExchangeRoles(
	t *testing.T,
	exchange *rekeyOuterExchange,
	requestSource netip.Addr,
	responseSource netip.Addr,
	requestOriginalInitiator bool,
) {
	t.Helper()
	assertRekeyExchangeNATT(t, exchange)
	if exchange.request.source != requestSource || exchange.request.destination != responseSource ||
		exchange.response.source != responseSource || exchange.response.destination != requestSource {
		t.Fatalf("lifetime exchange did not reverse the expected outer direction: key=%+v", exchange.key)
	}
	if exchange.request.flags&rekeyFlagResponse != 0 ||
		(exchange.request.flags&rekeyFlagInitiator != 0) != requestOriginalInitiator {
		t.Fatalf("lifetime request has invalid initiator/response flags: %02x", exchange.request.flags)
	}
	if exchange.response.flags&rekeyFlagResponse == 0 ||
		(exchange.response.flags&rekeyFlagInitiator != 0) == requestOriginalInitiator {
		t.Fatalf("lifetime response has invalid initiator/response flags: %02x", exchange.response.flags)
	}
}

func assertLifetimeSoftTimerDelay(
	t *testing.T,
	capture rekeyOuterCapture,
	pair rekeyIKEPair,
	createExchange *rekeyOuterExchange,
	minimum time.Duration,
	maximum time.Duration,
) {
	t.Helper()
	var authenticationCompleted time.Time
	for packetIndex := range capture.ikePackets {
		packet := capture.ikePackets[packetIndex]
		if packet.index >= createExchange.firstIndex || packet.pair != pair ||
			packet.exchangeType != lifetimeExchangeIKEAuth || packet.flags&rekeyFlagResponse == 0 {
			continue
		}
		if authenticationCompleted.IsZero() || packet.timestamp.After(authenticationCompleted) {
			authenticationCompleted = packet.timestamp
		}
	}
	if authenticationCompleted.IsZero() {
		t.Fatal("lifetime capture has no completed IKE_AUTH response before the local rekey")
	}
	delay := createExchange.request.timestamp.Sub(authenticationCompleted)
	if delay < minimum || delay > maximum {
		t.Fatalf("local rekey started %v after IKE_AUTH, expected soft lifetime in %v..%v", delay, minimum, maximum)
	}
}
