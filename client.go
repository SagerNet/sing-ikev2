package ikev2

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	clientReconnectInitialBackoff = time.Second
	clientReconnectMaximumBackoff = 60 * time.Second
)

var (
	errClientSessionStopped = E.New("IKEv2 client session stopped")
	errClientMobilityFailed = E.New("IKEv2 client mobility failed")
)

type Client struct {
	options       ClientOptions
	logger        logger.ContextLogger
	profile       *initiatorProfile
	policy        *proposalPolicy
	runtime       sessionRuntime
	dialer        *clientPathDialer
	readOptions   pathReadOptions
	frontHeadroom int
	rearHeadroom  int
	incoming      dataPacketQueue[*buf.Buffer]
	events        clientEventQueue
	closeOnce     sync.Once
	closedSignal  chan struct{}

	publishedSession atomic.Pointer[clientSession]
	suspended        atomic.Bool

	access         sync.Mutex
	started        bool
	closed         bool
	terminalError  error
	lastError      error
	stateChanged   chan struct{}
	wake           chan struct{}
	currentSession *clientSession
	initial        bool
	retryAt        time.Time
	backoff        time.Duration
	addressOffset  int
	cancel         context.CancelFunc
	done           chan struct{}
}

type clientEvent struct {
	session *clientSession
	event   TunnelConfigurationEvent
}

type clientEventQueue struct {
	access sync.Mutex
	events []clientEvent
	closed bool
	wake   chan struct{}
	done   chan struct{}
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.IncomingPacketHeadroom == nil {
		options.IncomingPacketHeadroom = func() int { return 0 }
	}
	if !options.Server.IsValid() {
		return nil, E.New("missing IKEv2 server")
	}
	dialer, err := newClientPathDialer(options)
	if err != nil {
		return nil, err
	}
	runtime, err := newSessionRuntime(options.Timing)
	if err != nil {
		return nil, E.Cause(err, "validate timing options")
	}
	policy, err := newProposalPolicy(options.IKEProposals, options.ESPProposals, options.PostQuantum)
	if err != nil {
		return nil, err
	}
	profile, err := newInitiatorProfile(options, policy)
	if err != nil {
		return nil, err
	}
	frontHeadroom, rearHeadroom := options.DataPacketHeadroom()
	return &Client{
		options:       options,
		logger:        options.Logger,
		profile:       profile,
		policy:        policy,
		runtime:       runtime,
		dialer:        dialer,
		readOptions:   pathReadOptions{incomingHeadroom: options.IncomingPacketHeadroom, mtu: options.MTU},
		frontHeadroom: frontHeadroom,
		rearHeadroom:  rearHeadroom,
		incoming:      make(dataPacketQueue[*buf.Buffer], dataPacketQueueSize),
		closedSignal:  make(chan struct{}),
		events: clientEventQueue{
			wake: make(chan struct{}, 1),
			done: make(chan struct{}),
		},
		stateChanged: make(chan struct{}),
		wake:         make(chan struct{}, 1),
		backoff:      clientReconnectInitialBackoff,
	}, nil
}

func (c *Client) Start() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return ErrClientClosed
	}
	if c.started {
		return nil
	}
	ctx, cancel := context.WithCancel(c.options.Context)
	c.started = true
	c.initial = true
	c.cancel = cancel
	c.done = make(chan struct{})
	go c.supervise(ctx)
	go c.dispatchEvents()
	return nil
}

func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.access.Lock()
		c.markClosedLocked()
		c.stopSessionLocked()
		c.signalStateChangedLocked()
		started := c.started
		c.access.Unlock()
		if started {
			c.cancel()
			<-c.done
			c.events.access.Lock()
			c.events.closed = true
			c.events.events = nil
			c.events.access.Unlock()
			c.events.signal()
			<-c.events.done
		}
		c.incoming.drain()
	})
	return nil
}

func (c *Client) Ready() bool {
	return c.publishedSession.Load() != nil
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.access.Lock()
		terminalError := c.terminalError
		lastError := c.lastError
		closed := c.closed
		stateChanged := c.stateChanged
		c.access.Unlock()
		if terminalError != nil {
			return terminalError
		}
		if closed {
			return ErrClientClosed
		}
		if c.Ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			if lastError != nil {
				return E.Errors(ctx.Err(), E.Cause(lastError, "last IKEv2 session"))
			}
			return ctx.Err()
		case <-stateChanged:
		}
	}
}

func (c *Client) Status() ClientStatus {
	c.access.Lock()
	status := ClientStatus{
		Suspended:     c.suspended.Load(),
		TerminalError: c.terminalError,
		LastError:     c.lastError,
	}
	c.access.Unlock()
	session := c.publishedSession.Load()
	if session == nil {
		return status
	}
	peerStatus := session.peer.Load().status()
	status.Ready = true
	status.Configuration = peerStatus.configuration
	status.Transport = peerStatus.transport
	status.LocalAddress = peerStatus.local
	status.RemoteAddress = peerStatus.remote
	status.EstablishedAt = peerStatus.establishedAt
	return status
}

func (c *Client) StatusUpdated() <-chan struct{} {
	c.access.Lock()
	defer c.access.Unlock()
	return c.stateChanged
}

func (c *Client) Suspend() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed || c.suspended.Load() {
		return
	}
	c.suspended.Store(true)
	c.stopSessionLocked()
	c.signalStateChangedLocked()
}

func (c *Client) Resume() {
	if !c.suspended.Load() {
		return
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed || !c.suspended.Load() {
		return
	}
	c.suspended.Store(false)
	c.retryNowLocked()
	c.signalStateChangedLocked()
}

func (c *Client) RestartSession() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return
	}
	c.terminalError = nil
	c.lastError = nil
	c.initial = true
	c.stopSessionLocked()
	c.retryNowLocked()
	c.signalStateChangedLocked()
}

func (c *Client) UpdateNetwork() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed || c.suspended.Load() {
		return
	}
	session := c.currentSession
	if session != nil && c.publishedSession.Load() == session && session.ctx.Err() == nil {
		session.startMobility(true)
		return
	}
	c.terminalError = nil
	if session != nil {
		session.fail(errClientSessionStopped)
	}
	c.retryNowLocked()
	c.signalStateChangedLocked()
}

func (c *Client) ReadDataPackets(ctx context.Context) ([]*buf.Buffer, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.closedSignal:
		return nil, ErrClientClosed
	case buffer := <-c.incoming:
		return c.incoming.batch(buffer), nil
	}
}

func (c *Client) WriteDataPackets(packets [][]byte) ([]RejectedPacket, error) {
	if len(packets) == 0 {
		return nil, nil
	}
	if c.publishedSession.Load() == nil {
		return nil, ErrClientNotReady
	}
	return c.WriteDataPacketBuffers(newDataPacketBuffers(packets, c.frontHeadroom, c.rearHeadroom))
}

func (c *Client) WriteDataPacketBuffers(buffers []*buf.Buffer) ([]RejectedPacket, error) {
	if len(buffers) == 0 {
		return nil, nil
	}
	session := c.publishedSession.Load()
	if session == nil {
		buf.ReleaseMulti(buffers)
		return nil, ErrClientNotReady
	}
	rejected, err := session.peer.Load().writePackets(buffers)
	if err != nil {
		return rejected, ErrClientNotReady
	}
	return rejected, nil
}

func (c *Client) markClosedLocked() {
	if c.closed {
		return
	}
	c.closed = true
	close(c.closedSignal)
}

func (c *Client) unpublishAndDrain(session *clientSession) {
	if session == nil {
		c.publishedSession.Store(nil)
	} else {
		c.publishedSession.CompareAndSwap(session, nil)
	}
	if c.publishedSession.Load() == nil {
		c.incoming.drain()
	}
}

func (c *Client) stopSessionLocked() {
	session := c.currentSession
	c.unpublishAndDrain(nil)
	if session != nil {
		c.events.dropSession(session)
		session.fail(errClientSessionStopped)
	}
}

func (c *Client) retryNowLocked() {
	c.retryAt = time.Time{}
	c.backoff = clientReconnectInitialBackoff
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Client) signalStateChanged() {
	c.access.Lock()
	c.signalStateChangedLocked()
	c.access.Unlock()
}

func (c *Client) signalStateChangedLocked() {
	close(c.stateChanged)
	c.stateChanged = make(chan struct{})
}

func (c *Client) supervise(ctx context.Context) {
	defer close(c.done)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	for {
		c.access.Lock()
		if c.closed || ctx.Err() != nil {
			if !c.closed {
				c.markClosedLocked()
				c.unpublishAndDrain(nil)
				c.signalStateChangedLocked()
			}
			c.access.Unlock()
			return
		}
		idle := c.suspended.Load() || c.terminalError != nil
		delay := time.Until(c.retryAt)
		if idle || delay > 0 {
			c.access.Unlock()
			var timeout <-chan time.Time
			if !idle {
				timer.Reset(delay)
				timeout = timer.C
			}
			select {
			case <-ctx.Done():
			case <-c.wake:
			case <-timeout:
			}
			timer.Stop()
			continue
		}
		session := newClientSession(c, ctx, c.addressOffset)
		c.currentSession = session
		c.access.Unlock()
		err := session.run()
		session.teardown()
		c.finishSession(ctx, session, err)
	}
}

func (c *Client) finishSession(ctx context.Context, session *clientSession, err error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.currentSession == session {
		c.currentSession = nil
	}
	c.events.dropSession(session)
	c.unpublishAndDrain(session)
	defer c.signalStateChangedLocked()
	if c.closed || ctx.Err() != nil || E.IsMulti(err, errClientSessionStopped) {
		return
	}
	established := session.peer.Load() != nil
	if !established {
		c.addressOffset++
	}
	c.lastError = err
	if E.IsMulti(err, ErrClientAuthenticationFailed) {
		c.terminalError = err
		c.logger.ErrorContext(ctx, "IKEv2 client failed permanently: ", err)
		return
	}
	var delay time.Duration
	if E.IsMulti(err, errClientMobilityFailed) {
		c.backoff = clientReconnectInitialBackoff
	} else {
		delay = c.backoff
		c.backoff = min(c.backoff*2, clientReconnectMaximumBackoff)
	}
	c.retryAt = time.Now().Add(delay)
	if established {
		c.logger.ErrorContext(ctx, "IKEv2 session ended, reconnecting in ", delay, ": ", err)
	} else {
		c.logger.ErrorContext(ctx, "IKEv2 session failed, retrying in ", delay, ": ", err)
	}
}

func (c *Client) configureAndPublish(session *clientSession, peer *peerSession) error {
	c.access.Lock()
	if c.closed || c.suspended.Load() || c.currentSession != session || session.ctx.Err() != nil {
		c.access.Unlock()
		_ = peer.finish(nil)
		return errClientSessionStopped
	}
	reason := TunnelConfigurationEventReestablishment
	if c.initial {
		reason = TunnelConfigurationEventInitial
	}
	c.access.Unlock()

	configuration := peer.status().configuration
	if c.options.OnTunnelConfiguration != nil {
		err := c.options.OnTunnelConfiguration(TunnelConfigurationEvent{
			Reason:        reason,
			Configuration: configuration,
		})
		if err != nil {
			_ = peer.finish(err)
			return E.Cause(err, "apply tunnel configuration")
		}
	}

	c.access.Lock()
	if c.closed || c.suspended.Load() || c.currentSession != session || session.ctx.Err() != nil {
		c.access.Unlock()
		_ = peer.finish(nil)
		return errClientSessionStopped
	}
	c.publishedSession.Store(session)
	initial := c.initial
	c.initial = false
	c.lastError = nil
	c.backoff = clientReconnectInitialBackoff
	c.signalStateChangedLocked()
	c.access.Unlock()

	action := "re-established"
	if initial {
		action = "established"
	}
	c.logger.InfoContext(session.ctx, "IKEv2 tunnel ", action, " to ", session.remote(), ", assigned ", strings.Join(common.Map(configuration.Addresses, netip.Prefix.String), " "))
	return nil
}

func (c *Client) dispatchEvents() {
	defer close(c.events.done)
	for {
		c.events.access.Lock()
		if c.events.closed {
			c.events.access.Unlock()
			return
		}
		if len(c.events.events) == 0 {
			c.events.access.Unlock()
			<-c.events.wake
			continue
		}
		event := c.events.events[0]
		c.events.events[0] = clientEvent{}
		c.events.events = c.events.events[1:]
		c.events.access.Unlock()
		session := event.session
		if c.publishedSession.Load() != session || session.ctx.Err() != nil {
			continue
		}
		if c.options.OnTunnelConfiguration != nil {
			err := c.options.OnTunnelConfiguration(event.event)
			if err != nil {
				session.fail(E.Cause(err, "apply tunnel configuration"))
				continue
			}
		}
		c.signalStateChanged()
	}
}

func (q *clientEventQueue) push(event clientEvent) {
	q.access.Lock()
	if q.closed {
		q.access.Unlock()
		return
	}
	q.events = append(q.events, event)
	q.access.Unlock()
	q.signal()
}

func (q *clientEventQueue) dropSession(session *clientSession) {
	q.access.Lock()
	q.events = slices.DeleteFunc(q.events, func(event clientEvent) bool {
		return event.session == session
	})
	q.access.Unlock()
}

func (q *clientEventQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}
