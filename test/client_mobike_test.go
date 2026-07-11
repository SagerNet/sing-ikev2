package test

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

var strongSwanRawRemoteEndpoint = regexp.MustCompile(`remote-host=(\S+) remote-port=(\d+)`)

func TestClientMOBIKEUpdateToStrongSwanServer(t *testing.T) {
	t.Parallel()
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{mobike: true})
	initial := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(rekeySASnapshot) bool { return true })
	initialRemote := strongSwanRemoteEndpoint(t, initial.raw)
	exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
	logBefore := readRekeyStrongSwanLog(t, environment.server)
	environment.client.UpdateNetwork()
	deadline := time.Now().Add(10 * time.Second)
	var updated rekeySASnapshotEvidence
	for {
		updated = waitForSingleRekeySASnapshotEvidence(t, environment.server, func(rekeySASnapshot) bool { return true })
		if strongSwanRemoteEndpoint(t, updated.raw) != initialRemote {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("strongSwan kept the client endpoint %s after the network update", initialRemote)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if updated.snapshot != initial.snapshot {
		t.Fatalf("network update replaced the SAs instead of moving them: %+v -> %+v", initial.snapshot, updated.snapshot)
	}
	logIncrement := rekeyStrongSwanLogIncrement(t, logBefore, readRekeyStrongSwanLog(t, environment.server))
	if !strings.Contains(logIncrement, "parsed INFORMATIONAL request") || !strings.Contains(logIncrement, "N(UPD_SA_ADDR)") {
		t.Fatalf("strongSwan did not receive UPDATE_SA_ADDRESSES:\n%s", logIncrement)
	}
	exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 2)
	select {
	case <-environment.configurationEvents:
		t.Fatal("client reconnected instead of updating the SA addresses")
	default:
	}
}

func strongSwanRemoteEndpoint(t *testing.T, rawSAs string) string {
	t.Helper()
	match := strongSwanRawRemoteEndpoint.FindStringSubmatch(rawSAs)
	if match == nil {
		t.Fatalf("strongSwan SA list has no remote endpoint:\n%s", rawSAs)
	}
	return match[1] + ":" + match[2]
}
