package test

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	ikev2 "github.com/sagernet/sing-ikev2"
	M "github.com/sagernet/sing/common/metadata"
)

type clientUnreachableNetwork struct {
	unreachable             atomic.Bool
	rejectedInitialRequests atomic.Int32
}

type clientUnreachablePacketConn struct {
	net.PacketConn
	network *clientUnreachableNetwork
}

func (c *clientUnreachablePacketConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	if c.network.unreachable.Load() {
		if M.SocksaddrFromNet(destination).Port == ikev2.IKEPort {
			c.network.rejectedInitialRequests.Add(1)
		}
		return 0, syscall.ENETUNREACH
	}
	return c.PacketConn.WriteTo(packet, destination)
}

func (c *clientUnreachablePacketConn) Upstream() any {
	return c.PacketConn
}

func TestClientSuspendResume(t *testing.T) {
	t.Parallel()
	observer := &clientPacketObserver{}
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{observer: observer})
	client := environment.client
	exchangeClientEcho(t, client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
	status := client.Status()
	if status.Suspended || !status.Ready {
		t.Fatalf("expected an active ready client, got status %+v", status)
	}
	suspendRecord := len(observer.snapshot())
	statusUpdated := client.StatusUpdated()
	client.Suspend()
	waitClientStatusUpdated(t, statusUpdated, time.Second)
	status = client.Status()
	if !status.Suspended || status.Ready {
		t.Fatalf("expected a suspended client that is not ready, got status %+v", status)
	}
	environment.server.waitForNoSA(t)
	request := buildICMPEchoRequest(t, environment.clientAddress, environment.serverAddress, 0x5a00, 2, []byte("sing-ikev2-suspended"))
	writeError := writeClientDataPacket(client, request)
	if !errors.Is(writeError, ikev2.ErrClientNotReady) {
		t.Fatalf("write through a suspended client: %v", writeError)
	}
	suspendedContext, cancelSuspended := context.WithTimeout(environment.ctx, 1500*time.Millisecond)
	readErrors := make(chan error, 1)
	go func() {
		_, readError := readClientDataPacket(suspendedContext, client)
		readErrors <- readError
	}()
	waitError := client.WaitReady(suspendedContext)
	readError := <-readErrors
	cancelSuspended()
	if !errors.Is(waitError, context.DeadlineExceeded) {
		t.Fatalf("wait for a suspended client: %v", waitError)
	}
	if !errors.Is(readError, context.DeadlineExceeded) {
		t.Fatalf("read from a suspended client: %v", readError)
	}
	if slices.ContainsFunc(observer.snapshot()[suspendRecord:], func(packet clientObservedPacket) bool {
		return packet.outgoing && packet.ikePacket.exchangeType == rekeyExchangeIKESAInit
	}) {
		t.Fatal("suspended client started a new IKE SA")
	}
	client.Resume()
	if client.Status().Suspended {
		t.Fatal("expected resumed client not to report Suspended")
	}
	waitForSessionConfiguration(t, client, environment.configurationEvents, 5*time.Second)
	environment.server.waitForInstalledChild(t)
	exchangeClientEcho(t, client, environment.ctx, environment.clientAddress, environment.serverAddress, 3)
}

func TestClientReconnectsImmediatelyDuringBackoff(t *testing.T) {
	t.Parallel()
	for _, scenario := range []struct {
		name      string
		reconnect func(client *ikev2.Client)
	}{
		{name: "restart_session", reconnect: (*ikev2.Client).RestartSession},
		{name: "suspend_resume", reconnect: func(client *ikev2.Client) {
			client.Suspend()
			client.Resume()
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			t.Parallel()
			network := &clientUnreachableNetwork{}
			environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{
				wrapPacketConn: func(conn net.PacketConn) net.PacketConn {
					return &clientUnreachablePacketConn{PacketConn: conn, network: network}
				},
			})
			waitForAttempts := func(attempts int32, timeout time.Duration) int32 {
				deadline := time.Now().Add(timeout)
				for network.rejectedInitialRequests.Load() < attempts && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				return network.rejectedInitialRequests.Load()
			}
			network.unreachable.Store(true)
			environment.client.RestartSession()
			if waitForAttempts(1, 500*time.Millisecond) < 1 {
				t.Fatal("client did not reconnect right after a session restart")
			}
			attempts := waitForAttempts(3, 6*time.Second)
			if attempts < 3 {
				t.Fatalf("client made only %d reconnect attempts while the network was unreachable", attempts)
			}
			scenario.reconnect(environment.client)
			if waitForAttempts(attempts+1, 500*time.Millisecond) <= attempts {
				t.Fatal("client did not reconnect right away during a pending reconnect backoff")
			}
			network.unreachable.Store(false)
			waitForSessionConfiguration(t, environment.client, environment.configurationEvents, 4*time.Second)
			environment.server.waitForInstalledChild(t)
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
		})
	}
}

var _ net.PacketConn = (*clientUnreachablePacketConn)(nil)

func waitClientStatusUpdated(t *testing.T, updated <-chan struct{}, timeout time.Duration) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-updated:
	case <-timer.C:
		t.Fatal("client did not signal a status update")
	}
}
