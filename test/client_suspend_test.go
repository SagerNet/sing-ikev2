package test

import (
	"context"
	"errors"
	"net"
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

func TestClientSuspendResume(t *testing.T) {
	t.Parallel()
	observer := &clientPacketObserver{}
	environment := startClientLifecycleEnvironment(t, clientLifecycleOptions{observer: observer})
	client := environment.client
	exchangeClientEcho(t, client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
	if client.Suspended() {
		t.Fatal("expected active client not to report Suspended()")
	}
	suspendRecord := len(observer.snapshot())
	client.Suspend()
	if !client.Suspended() {
		t.Fatal("expected suspended client to report Suspended()")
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
	for _, packet := range observer.snapshot()[suspendRecord:] {
		if packet.outgoing && packet.ikePacket.exchangeType == rekeyExchangeIKESAInit {
			t.Fatal("suspended client started a new IKE SA")
		}
	}
	client.Resume()
	if client.Suspended() {
		t.Fatal("expected resumed client not to report Suspended()")
	}
	waitForTunnelConfiguration(t, client, environment.configurationEvents, 5*time.Second)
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
			waitForTunnelConfiguration(t, environment.client, environment.configurationEvents, 4*time.Second)
			environment.server.waitForInstalledChild(t)
			exchangeClientEcho(t, environment.client, environment.ctx, environment.clientAddress, environment.serverAddress, 1)
		})
	}
}

var _ net.PacketConn = (*clientUnreachablePacketConn)(nil)
