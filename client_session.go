package ikev2

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const clientHandshakeMinimumTimeout = 30 * time.Second

type clientSession struct {
	client        *Client
	ctx           context.Context
	cancel        context.CancelFunc
	addressOffset int
	peer          atomic.Pointer[peerSession]
	wake          chan struct{}
	readerWait    sync.WaitGroup
	mobilityWait  sync.WaitGroup

	access             sync.Mutex
	packets            []sessionPacket
	failures           []pathFailure
	failure            error
	closed             bool
	paths              []clientPath
	currentPath        clientPath
	mobilityGeneration uint64
	mobilityCancel     context.CancelFunc
	candidate          clientPath
	candidateResult    chan error
}

func newClientSession(client *Client, ctx context.Context, addressOffset int) *clientSession {
	ctx, cancel := context.WithCancel(ctx)
	return &clientSession{
		client:        client,
		ctx:           ctx,
		cancel:        cancel,
		addressOffset: addressOffset,
		wake:          make(chan struct{}, 1),
	}
}

func (s *clientSession) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *clientSession) fail(err error) {
	s.access.Lock()
	if s.failure == nil {
		s.failure = err
	}
	s.access.Unlock()
	s.cancel()
}

func (s *clientSession) run() error {
	peer, err := s.establish()
	if err == nil {
		err = s.client.configureAndPublish(s, peer)
	}
	if err == nil {
		err = peer.run()
		if err != nil && s.mobilityActive() {
			err = E.Cause1(errClientMobilityFailed, err)
		}
	}
	s.access.Lock()
	failure := s.failure
	s.access.Unlock()
	if failure != nil {
		return failure
	}
	return err
}

func (s *clientSession) teardown() {
	s.cancel()
	s.access.Lock()
	s.closed = true
	paths := s.paths
	packets := s.packets
	s.paths, s.packets, s.failures = nil, nil, nil
	s.access.Unlock()
	s.mobilityWait.Wait()
	for _, path := range paths {
		_ = path.close()
	}
	s.readerWait.Wait()
	for _, packet := range packets {
		packet.buffer.Release()
	}
}

func (s *clientSession) establish() (*peerSession, error) {
	c := s.client
	destinations, err := c.dialer.resolve(s.ctx)
	if err != nil {
		return nil, err
	}
	destination := destinations[s.addressOffset%len(destinations)]
	attempts := c.dialer.attempts(c.runtime.retransmissionDelays)
	for index := 0; ; index++ {
		attempt := attempts[index]
		peer, transportFailure, err := s.handshake(destination, attempt)
		if err == nil {
			return peer, nil
		}
		err = E.Cause(err, "IKEv2 handshake with ", destination, " over ", string(attempt.transport))
		if !transportFailure || index == len(attempts)-1 || s.ctx.Err() != nil {
			return nil, err
		}
		c.logger.DebugContext(s.ctx, err, ", falling back to ", string(attempts[index+1].transport))
		s.access.Lock()
		paths := s.paths
		packets := s.packets
		s.paths, s.packets, s.failures = nil, nil, nil
		s.access.Unlock()
		for _, path := range paths {
			_ = path.close()
		}
		for _, packet := range packets {
			packet.buffer.Release()
		}
	}
}

func (s *clientSession) takeHandshake() ([]sessionPacket, []pathFailure) {
	s.access.Lock()
	defer s.access.Unlock()
	packets, failures := s.packets, s.failures
	s.packets, s.failures = nil, nil
	return packets, failures
}

func (s *clientSession) attach(peer *peerSession, remaining []sessionPacket, failures []pathFailure) {
	s.access.Lock()
	s.peer.Store(peer)
	queuedPackets, queuedFailures := s.packets, s.failures
	s.packets, s.failures = nil, nil
	s.access.Unlock()
	for _, packet := range remaining {
		peer.receiveIKE(packet.ref, packet.buffer)
	}
	for _, packet := range queuedPackets {
		peer.receiveIKE(packet.ref, packet.buffer)
	}
	for _, failure := range failures {
		peer.pathFailed(failure.path, failure.err)
	}
	for _, failure := range queuedFailures {
		peer.pathFailed(failure.path, failure.err)
	}
}

func (s *clientSession) handshake(destination M.Socksaddr, attempt clientPathAttempt) (*peerSession, bool, error) {
	c := s.client
	ctx, cancel := context.WithTimeout(s.ctx, max(2*c.runtime.requestTimeout, clientHandshakeMinimumTimeout))
	defer cancel()
	path, err := c.dialer.dial(ctx, destination, attempt.transport)
	if err != nil {
		return nil, true, err
	}
	if !s.addPath(path, true) {
		_ = path.close()
		return nil, false, s.ctx.Err()
	}
	var floatErr error
	handshake, err := startInitiatorHandshake(initiatorHandshakeOptions{
		profile:              c.profile,
		path:                 path,
		retransmissionDelays: attempt.retransmissionDelays,
		floatPath: func(ikePath) (ikePath, error) {
			var floated clientPath
			floated, floatErr = c.dialer.float(ctx, path)
			if floatErr != nil {
				return nil, floatErr
			}
			if !s.addPath(floated, true) {
				_ = floated.close()
				return nil, s.ctx.Err()
			}
			s.closePath(path)
			return floated, nil
		},
	}, time.Now())
	if err != nil {
		return nil, false, err
	}
	defer handshake.close()
	timer := time.NewTimer(time.Until(handshake.retransmitDeadline()))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			if s.ctx.Err() != nil {
				return nil, false, s.ctx.Err()
			}
			return nil, true, E.New("handshake timed out")
		case <-s.wake:
		case <-timer.C:
		}
		packets, failures := s.takeHandshake()
		now := time.Now()
		for index, packet := range packets {
			done, err := handshake.receive(packet.buffer.Bytes(), packet.ref.path(), now)
			packet.buffer.Release()
			if err == nil && !done {
				continue
			}
			var peer *peerSession
			if err == nil {
				peer, err = newPeerSession(peerSessionOptions{
					ctx:     s.ctx,
					logger:  c.logger,
					runtime: c.runtime,
					policy:  c.policy,
					mtu:     c.options.MTU,
					hooks: peerSessionHooks{
						configurationChanged: func(event TunnelConfigurationEvent) {
							c.events.push(clientEvent{session: s, event: event})
						},
						mobilityRequired: func(err error) {
							c.logger.DebugContext(s.ctx, "IKEv2 path failed, probing MOBIKE paths: ", err)
							s.startMobility(false)
						},
						migrationFinished: s.migrationFinished,
					},
				}, handshake.seed)
			}
			if err != nil {
				for _, remaining := range packets[index+1:] {
					remaining.buffer.Release()
				}
				return nil, floatErr != nil, err
			}
			s.attach(peer, packets[index+1:], failures)
			return peer, false, nil
		}
		for _, failure := range failures {
			if samePath(failure.path, handshake.path) {
				return nil, true, E.Cause(failure.err, "IKEv2 path failed")
			}
		}
		if !now.Before(handshake.retransmitDeadline()) {
			err = handshake.retransmit(now)
			if err != nil {
				return nil, E.IsMulti(err, errRetransmissionExhausted), err
			}
		}
		timer.Reset(time.Until(handshake.retransmitDeadline()))
	}
}

func (s *clientSession) addPath(path clientPath, current bool) bool {
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return false
	}
	s.paths = append(s.paths, path)
	if current {
		s.currentPath = path
	}
	s.readerWait.Go(func() {
		path.serve(s, s.client.readOptions)
	})
	return true
}

func (s *clientSession) remote() M.Socksaddr {
	s.access.Lock()
	path := s.currentPath
	s.access.Unlock()
	return clientPathRemote(path)
}

func clientPathRemote(path clientPath) M.Socksaddr {
	if peer := path.traits().peer; peer.IsValid() {
		return M.SocksaddrFromNetIP(peer)
	}
	return path.destination()
}

func (s *clientSession) closePath(path clientPath) {
	s.access.Lock()
	s.paths = slices.DeleteFunc(s.paths, func(it clientPath) bool {
		return it == path
	})
	s.access.Unlock()
	_ = path.close()
}

func (s *clientSession) receiveIKE(ref pathRef, buffer *buf.Buffer) {
	if peer := s.peer.Load(); peer != nil {
		peer.receiveIKE(ref, buffer)
		return
	}
	s.access.Lock()
	peer := s.peer.Load()
	if peer == nil && !s.closed && len(s.packets) < handshakeInboxLimit {
		s.packets = append(s.packets, sessionPacket{ref: ref, buffer: buffer})
		s.access.Unlock()
		s.signal()
		return
	}
	s.access.Unlock()
	if peer != nil {
		peer.receiveIKE(ref, buffer)
	} else {
		buffer.Release()
	}
}

func (s *clientSession) receiveESP(ref pathRef, buffer *buf.Buffer) {
	peer := s.peer.Load()
	if peer == nil || s.client.publishedSession.Load() != s {
		buffer.Release()
		return
	}
	if !peer.openESP(ref, buffer) {
		return
	}
	if s.client.publishedSession.Load() != s {
		buffer.Release()
		return
	}
	s.client.incoming.push(buffer)
}

func (s *clientSession) pathFailed(path ikePath, err error) {
	if peer := s.peer.Load(); peer != nil {
		peer.pathFailed(path, err)
		return
	}
	s.access.Lock()
	peer := s.peer.Load()
	if peer == nil && !s.closed {
		s.failures = append(s.failures, pathFailure{path: path, err: err})
		s.access.Unlock()
		s.signal()
		return
	}
	s.access.Unlock()
	if peer != nil {
		peer.pathFailed(path, err)
	}
}
