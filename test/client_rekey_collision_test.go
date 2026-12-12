package test

import (
	"net"
	"slices"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	"github.com/sagernet/sing/common"
)

func TestClientSimultaneousRekey(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name        string
		ike         bool
		postQuantum bool
	}{
		{name: "child"},
		{name: "ike", ike: true},
		{name: "child_post_quantum", postQuantum: true},
		{name: "ike_post_quantum", ike: true, postQuantum: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			barrier := newRekeyCollisionBarrier()
			barrier.localOriginalInitiator = true
			t.Cleanup(barrier.abort)
			var timing ikev2.TimingOptions
			if scenario.ike {
				timing.IKESALifetime = ikev2.LifetimeOptions{Soft: 10 * time.Second, Hard: 25 * time.Second}
			}
			observer := &clientPacketObserver{}
			options := clientLifecycleOptions{
				timing:      timing,
				observer:    observer,
				postQuantum: scenario.postQuantum,
				wrapPacketConn: func(conn net.PacketConn) net.PacketConn {
					barrier.access.Lock()
					barrier.packetConn = conn
					barrier.access.Unlock()
					return &rekeyCollisionPacketConn{PacketConn: conn, barrier: barrier}
				},
			}
			if scenario.postQuantum {
				options.ikeProposal = "aes128gcm16-prfsha256-curve25519-ke1_mlkem768"
				options.espProposal = "aes128gcm16-curve25519-ke1_mlkem768"
			}
			environment := startClientLifecycleEnvironment(t, options)
			if scenario.postQuantum {
				environment.server.waitForNegotiatedAlgorithms(t, "ML_KEM_768")
			}
			initial := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(rekeySASnapshot) bool { return true })
			assertLifetimeStrongSwanInitiatorRole(t, initial.raw, false)
			waitForRekeyXFRMStateEvidence(t, environment.server, initial.snapshot.child)
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
			var firstRequestMessage uint32
			for _, packet := range observer.snapshot() {
				if !packet.outgoing && packet.ikePacket.response() && packet.ikePacket.exchangeType == lifetimeExchangeIKEAuth {
					firstRequestMessage = packet.ikePacket.messageID + 1
				}
			}
			if firstRequestMessage == 0 {
				t.Fatal("client collision socket did not observe the initial IKE_AUTH response")
			}
			logBefore := readRekeyStrongSwanLog(t, environment.server)
			barrier.arm(initial.snapshot.ike)
			if !scenario.ike {
				outboundState := loadStrongSwanOutboundXFRMState(t, environment.server, initial.snapshot.child.outbound)
				replaceStrongSwanXFRMSequence(t, environment.server, &outboundState, ^uint32(0)-1<<19)
				exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 100)
			}
			localRequestTimer := time.NewTimer(12 * time.Second)
			defer localRequestTimer.Stop()
			select {
			case <-barrier.localRequestReady:
			case <-localRequestTimer.C:
				t.Fatal("client did not initiate the collision rekey at its soft lifetime")
			}
			peerSelector := "--child"
			peerName := strongSwanConnection
			if scenario.ike {
				peerSelector = "--ike"
				peerName = "interop-server"
			}
			peerRekey := startStrongSwanRekey(t, environment.server, peerSelector, peerName)
			t.Cleanup(peerRekey.cancel)
			waitForPeerCollisionRequest(t, barrier)
			releaseError := barrier.releaseLocalRequest()
			if releaseError != nil {
				t.Fatalf("release simultaneous client/strongSwan rekey requests: %v", releaseError)
			}
			for sequence := 2; sequence <= 17; sequence++ {
				exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, sequence)
				time.Sleep(20 * time.Millisecond)
			}
			peerRekey.wait(t)
			barrier.assertSingleRequests(t, firstRequestMessage)
			converged := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(snapshot rekeySASnapshot) bool {
				if scenario.ike {
					return snapshot.ike != initial.snapshot.ike && snapshot.child == initial.snapshot.child
				}
				return snapshot.ike == initial.snapshot.ike && snapshot.child != initial.snapshot.child
			})
			branch := assertRekeyCollisionStrongSwanLog(t,
				rekeyStrongSwanLogIncrement(t, logBefore, readRekeyStrongSwanLog(t, environment.server)),
				rekeyCollisionScenarioOptions{ikeCollision: scenario.ike, postQuantum: scenario.postQuantum},
			)
			assertLifetimeStrongSwanInitiatorRole(t, converged.raw, scenario.ike && branch == rekeyCollisionGoReplacementLoses)
			waitForRekeyXFRMStateEvidence(t, environment.server, converged.snapshot.child)
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 18)
			probeRekey := startStrongSwanRekey(t, environment.server, "--child", strongSwanConnection)
			t.Cleanup(probeRekey.cancel)
			probeRekey.wait(t)
			probe := waitForSingleRekeySASnapshotEvidence(t, environment.server, func(snapshot rekeySASnapshot) bool {
				return snapshot.ike == converged.snapshot.ike && snapshot.child != converged.snapshot.child
			})
			waitForRekeyXFRMStateEvidence(t, environment.server, probe.snapshot.child)
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 19)
			assertNoNewSession(t, environment.configurationEvents, "client reestablished instead of resolving the rekey collision in place")
			capturePath := environment.server.stopCapture(t)
			capture, captureError := readRekeyOuterCapture(capturePath)
			if captureError != nil {
				t.Fatalf("read client rekey collision capture: %v", captureError)
			}
			assertClientRekeyCollisionCapture(t, capture, initial.snapshot, converged.snapshot, probe.snapshot, scenario.ike, branch, scenario.postQuantum)
		})
	}
}

func assertClientRekeyCollisionCapture(
	t *testing.T,
	capture rekeyOuterCapture,
	initial rekeySASnapshot,
	converged rekeySASnapshot,
	probe rekeySASnapshot,
	ike bool,
	branch rekeyCollisionBranch,
	postQuantum bool,
) {
	t.Helper()
	if slices.ContainsFunc(capture.ikePackets, func(packet rekeyOuterIKEPacket) bool {
		return packet.exchangeType == rekeyExchangeIKESAInit && packet.pair.initiator != initial.ike.initiator ||
			packet.exchangeType == lifetimeExchangeIKEAuth && packet.pair != initial.ike
	}) {
		t.Fatal("client collision capture contains a replacement IKE_SA_INIT/IKE_AUTH handshake")
	}
	exchanges, exchangeError := buildRekeyOuterExchanges(capture.ikePackets)
	if exchangeError != nil {
		t.Fatalf("build client collision exchanges: %v", exchangeError)
	}
	clientAddress := rekeyCaptureInitiatorAddress(t, capture.ikePackets, initial.ike)
	oldCreates := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeCreateChildSA)
	peerCreates, localCreates := splitRekeyCollisionExchanges(oldCreates, clientAddress)
	expectedPeerCreates := 2
	if ike {
		expectedPeerCreates = 1
	}
	if len(localCreates) != 1 || len(peerCreates) != expectedPeerCreates {
		t.Fatalf("client collision did not complete both CREATE_CHILD_SA exchanges: local=%d peer=%d", len(localCreates), len(peerCreates))
	}
	localCreate := localCreates[0]
	peerCreate := peerCreates[0]
	assertSimultaneousRekeyRequests(t, localCreate, peerCreate)
	peerAddress := localCreate.request.destination
	oldInformationals := rekeyExchangesFor(exchanges, initial.ike, rekeyExchangeInformational)
	var probeCreate *rekeyOuterExchange
	var probeDelete *rekeyOuterExchange
	var lastCollisionDelete int
	if ike {
		survivorCreates := rekeyExchangesFor(exchanges, converged.ike, rekeyExchangeCreateChildSA)
		survivorInformationals := rekeyExchangesFor(exchanges, converged.ike, rekeyExchangeInformational)
		if len(oldInformationals) != 1 || len(survivorCreates) != 1 || len(survivorInformationals) != 1 {
			t.Fatalf("client IKE collision did not delete the old IKE SA and rekey its surviving Child: old Delete=%d survivor CREATE=%d survivor Delete=%d",
				len(oldInformationals), len(survivorCreates), len(survivorInformationals))
		}
		redundantDeletes := common.Filter(exchanges, func(exchange *rekeyOuterExchange) bool {
			return exchange.key.exchangeType == rekeyExchangeInformational && exchange.key.pair != initial.ike && exchange.key.pair != converged.ike
		})
		peerWon := branch == rekeyCollisionGoReplacementLoses
		if (oldInformationals[0].request.source == peerAddress) != peerWon {
			t.Fatal("client IKE collision winner did not delete the old SA")
		}
		probeCreate = survivorCreates[0]
		probeDelete = survivorInformationals[0]
		expectedProbeDeleteMessage := uint32(1)
		if postQuantum {
			expectedProbeDeleteMessage++
		}
		if probeCreate.key.messageID != 0 || probeDelete.key.messageID != expectedProbeDeleteMessage || probeCreate.key.requestOriginalInitiator != peerWon {
			t.Fatal("surviving client IKE SA did not reset message IDs and retain the winner's initiator role")
		}
		lastCollisionDelete = oldInformationals[0].lastIndex
		if postQuantum {
			if len(redundantDeletes) != 0 {
				t.Fatal("client post-quantum collision deleted a redundant IKE SA instead of aborting the losing key exchange")
			}
		} else {
			if len(redundantDeletes) != 1 || redundantDeletes[0].key.messageID != 0 {
				t.Fatalf("client IKE collision did not delete exactly one redundant replacement at MID zero: %d", len(redundantDeletes))
			}
			if (redundantDeletes[0].request.source == peerAddress) == peerWon {
				t.Fatal("client IKE collision loser did not delete its redundant replacement")
			}
			lastCollisionDelete = max(lastCollisionDelete, redundantDeletes[0].lastIndex)
		}
	} else {
		probeCreate = peerCreates[1]
		var collisionDeletes []*rekeyOuterExchange
		for _, exchange := range oldInformationals {
			if exchange.firstIndex < probeCreate.firstIndex {
				collisionDeletes = append(collisionDeletes, exchange)
			} else if probeDelete == nil {
				probeDelete = exchange
			} else {
				t.Fatal("client Child collision probe generated multiple Delete exchanges")
			}
		}
		if postQuantum {
			if len(collisionDeletes) != 1 || probeDelete == nil ||
				(collisionDeletes[0].request.source == peerAddress) != (branch == rekeyCollisionGoReplacementLoses) {
				t.Fatalf("client post-quantum Child collision did not leave only the winner deleting the old SA: %d", len(collisionDeletes))
			}
			lastCollisionDelete = collisionDeletes[0].lastIndex
		} else {
			if len(collisionDeletes) != 2 || probeDelete == nil || collisionDeletes[0].request.source == collisionDeletes[1].request.source {
				t.Fatalf("client Child collision did not delete the old and redundant SAs from both creators: %d", len(collisionDeletes))
			}
			lastCollisionDelete = max(collisionDeletes[0].lastIndex, collisionDeletes[1].lastIndex)
		}
	}
	if probeCreate.request.source != peerAddress || probeDelete.request.source != peerAddress ||
		lastCollisionDelete >= probeCreate.firstIndex || probeCreate.lastIndex >= probeDelete.firstIndex {
		t.Fatal("strongSwan did not complete an independent Child rekey after resolving the client collision")
	}
	if postQuantum {
		followups := common.Filter(exchanges, func(exchange *rekeyOuterExchange) bool {
			return exchange.key.exchangeType == postQuantumFollowupExchangeType
		})
		collisionFollowups := common.Filter(followups, func(exchange *rekeyOuterExchange) bool {
			return exchange.firstIndex < probeCreate.firstIndex
		})
		probeFollowups := common.Filter(followups, func(exchange *rekeyOuterExchange) bool {
			return exchange.firstIndex >= probeCreate.firstIndex
		})
		if len(collisionFollowups) != 1 || len(probeFollowups) != 1 {
			t.Fatalf("post-quantum collision did not stop the losing key exchange: collision FOLLOWUP=%d probe FOLLOWUP=%d",
				len(collisionFollowups), len(probeFollowups))
		}
		winnerCreate := localCreate
		if branch == rekeyCollisionGoReplacementLoses {
			winnerCreate = peerCreate
		}
		collisionFollowup := collisionFollowups[0]
		probeFollowup := probeFollowups[0]
		if collisionFollowup.key.pair != initial.ike || collisionFollowup.request.source != winnerCreate.request.source ||
			collisionFollowup.key.messageID != winnerCreate.key.messageID+1 ||
			collisionFollowup.firstIndex <= winnerCreate.lastIndex || collisionFollowup.lastIndex >= lastCollisionDelete {
			t.Fatal("post-quantum collision did not complete only the winner's additional key exchange before deleting the old SA")
		}
		if probeFollowup.key.pair != converged.ike || probeFollowup.request.source != peerAddress ||
			probeFollowup.key.messageID != probeCreate.key.messageID+1 || probeDelete.key.messageID != probeFollowup.key.messageID+1 ||
			probeFollowup.firstIndex <= probeCreate.lastIndex || probeFollowup.lastIndex >= probeDelete.firstIndex {
			t.Fatal("strongSwan did not complete the subsequent Child rekey with the required additional key exchange")
		}
	}
	assertRekeyESPRange(t, capture.espPackets, initial.child, peerAddress, -1, min(localCreate.firstIndex, peerCreate.firstIndex))
	assertRekeyESPRange(t, capture.espPackets, converged.child, peerAddress, lastCollisionDelete, probeCreate.firstIndex)
	assertRekeyESPRange(t, capture.espPackets, probe.child, peerAddress, probeDelete.lastIndex, int(^uint(0)>>1))
}
