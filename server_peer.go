package ikev2

import (
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type serverPeer struct {
	server    *Server
	key       serverHalfOpenKey
	peer      atomic.Pointer[peerSession]
	wake      chan struct{}
	access    sync.Mutex
	packets   []sessionPacket
	failures  []pathFailure
	settled   int
	closed    bool
	waiters   []func()
	identity  string
	username  string
	addresses []netip.Prefix
	queue     OutboundQueue
}

func (p *serverPeer) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *serverPeer) receiveIKE(ref pathRef, buffer *buf.Buffer) {
	if session := p.peer.Load(); session != nil {
		session.receiveIKE(ref, buffer)
		return
	}
	p.access.Lock()
	session := p.peer.Load()
	if session == nil && !p.closed && len(p.packets) < handshakeInboxLimit {
		p.packets = append(p.packets, sessionPacket{ref: ref, buffer: buffer})
		p.access.Unlock()
		p.signal()
		return
	}
	p.access.Unlock()
	if session != nil {
		session.receiveIKE(ref, buffer)
	} else {
		buffer.Release()
	}
}

func (p *serverPeer) pathFailed(path ikePath, err error) {
	if session := p.peer.Load(); session != nil {
		session.pathFailed(path, err)
		return
	}
	p.access.Lock()
	session := p.peer.Load()
	if session == nil && !p.closed {
		p.failures = append(p.failures, pathFailure{path: path, err: err})
		p.access.Unlock()
		p.signal()
		return
	}
	p.access.Unlock()
	if session != nil {
		session.pathFailed(path, err)
	}
}

func (p *serverPeer) settle() {
	p.access.Lock()
	if p.closed {
		p.access.Unlock()
		return
	}
	p.settled++
	p.access.Unlock()
	p.signal()
}

func (p *serverPeer) onFinished(callback func()) {
	p.access.Lock()
	if p.closed {
		p.access.Unlock()
		callback()
		return
	}
	p.waiters = append(p.waiters, callback)
	p.access.Unlock()
}

func (p *serverPeer) takeHandshake() ([]sessionPacket, []pathFailure, int) {
	p.access.Lock()
	defer p.access.Unlock()
	packets, failures, settled := p.packets, p.failures, p.settled
	p.packets, p.failures, p.settled = nil, nil, 0
	return packets, failures, settled
}

func (p *serverPeer) attach(session *peerSession) {
	p.access.Lock()
	p.peer.Store(session)
	packets, failures := p.packets, p.failures
	p.packets, p.failures = nil, nil
	p.access.Unlock()
	for _, packet := range packets {
		session.receiveIKE(packet.ref, packet.buffer)
	}
	for _, failure := range failures {
		session.pathFailed(failure.path, failure.err)
	}
}

func (p *serverPeer) run(request *responderInitRequest, path ikePath) {
	s := p.server
	defer s.peerWait.Done()
	session, err := p.handshake(request, path)
	if err != nil {
		p.finish()
		if s.ctx.Err() == nil {
			s.logger.DebugContext(s.ctx, "IKEv2 handshake", describePeer(" with ", p.key.peer), " failed: ", err)
		}
		return
	}
	err = session.run()
	remote := session.status().remote
	p.finish()
	if err != nil {
		s.logger.InfoContext(s.ctx, "IKEv2 session of ", p.identity, describePeer(" from ", remote), " ended: ", err)
	} else if s.ctx.Err() == nil {
		s.logger.InfoContext(s.ctx, "IKEv2 session of ", p.identity, describePeer(" from ", remote), " closed")
	}
}

func (p *serverPeer) finish() {
	s := p.server
	if p.queue != nil {
		s.routes.unregister(p.addresses)
		err := p.queue.Close()
		if err != nil {
			s.logger.DebugContext(s.ctx, "close outbound queue: ", err)
		}
	}
	if p.addresses != nil {
		s.pool.release(p.addresses)
	}
	if p.peer.Load() != nil {
		s.sessions.remove(p.identity, p)
	}
	s.removeHalfOpen(p)
	p.access.Lock()
	p.closed = true
	packets := p.packets
	waiters := p.waiters
	p.packets, p.failures, p.waiters = nil, nil, nil
	p.access.Unlock()
	for _, packet := range packets {
		packet.buffer.Release()
	}
	for _, waiter := range waiters {
		waiter()
	}
}

func (p *serverPeer) handshake(request *responderInitRequest, path ikePath) (*peerSession, error) {
	s := p.server
	responderSPI := s.allocateIKESPI(p)
	inboundSPI := s.allocateChildSPI(p)
	h, err := startResponderHandshake(responderHandshakeOptions{
		profile:              s.profile,
		request:              request,
		path:                 path,
		responderSPI:         responderSPI,
		inboundChildSPI:      inboundSPI,
		retransmissionDelays: s.runtime.retransmissionDelays,
	})
	if err != nil {
		s.releaseIKESPI(responderSPI)
		s.releaseChildSPI(inboundSPI)
		return nil, err
	}
	var session *peerSession
	defer func() {
		h.close()
		if session == nil {
			s.releaseIKESPI(responderSPI)
			s.releaseChildSPI(inboundSPI)
		}
	}()
	timer := time.NewTimer(serverHandshakeTimeout)
	defer timer.Stop()
	var (
		authorization *responderAuthorization
		pending       int
	)
	for {
		packets, failures, settled := p.takeHandshake()
		pending -= settled
		for index, packet := range packets {
			var progress responderProgress
			progress, err = p.receiveHandshake(h, packet)
			packet.buffer.Release()
			if err == nil && progress == responderAuthorized {
				current := h.authorization()
				authorization = &current
				if current.initialContact {
					pending = s.sessions.initialContact(current.identity, h.path.ref(), p.settle)
				}
			}
			if err != nil {
				for _, remaining := range packets[index+1:] {
					remaining.buffer.Release()
				}
				return nil, err
			}
		}
		for _, failure := range failures {
			if samePath(failure.path, h.path) {
				return nil, E.Cause(failure.err, "read IKEv2 handshake path")
			}
		}
		if authorization != nil {
			var addresses []netip.Prefix
			addresses, err = s.pool.acquire(authorization.username, authorization.requested)
			if err == nil {
				p.addresses = addresses
				session, err = p.establish(h, *authorization)
				return session, err
			}
			if pending <= 0 {
				h.refuse(notificationTypeInternalAddressFailure)
				return nil, E.Cause(err, "allocate addresses for ", authorization.identity)
			}
		}
		select {
		case <-s.ctx.Done():
			return nil, s.ctx.Err()
		case <-timer.C:
			return nil, E.New("handshake timed out")
		case <-p.wake:
		}
	}
}

func (p *serverPeer) receiveHandshake(h *responderHandshake, packet sessionPacket) (responderProgress, error) {
	data := packet.buffer.Bytes()
	header, err := parseIKEHeader(data)
	if err != nil {
		return responderInProgress, nil
	}
	if header.exchangeType == exchangeTypeIKESAInit {
		h.receiveInit(data, packet.ref.path())
		return responderInProgress, nil
	}
	return h.receive(data, header, packet.ref.path(), time.Now())
}

func (p *serverPeer) establish(h *responderHandshake, authorization responderAuthorization) (*peerSession, error) {
	s := p.server
	seed, err := h.prepareAcceptance(p.addresses, s.transport.additionalAddresses(h.path))
	if err != nil {
		return nil, err
	}
	session, err := newPeerSession(peerSessionOptions{
		ctx:     s.ctx,
		logger:  s.logger,
		runtime: s.runtime,
		policy:  s.profile.policy,
		mtu:     s.options.MTU,
		hooks: peerSessionHooks{
			allocateIKESPI: func() uint64 {
				return s.allocateIKESPI(p)
			},
			releaseIKESPI: s.releaseIKESPI,
			allocateChildSPI: func() uint32 {
				return s.allocateChildSPI(p)
			},
			releaseChildSPI: s.releaseChildSPI,
		},
	}, seed)
	if err != nil {
		return nil, err
	}
	p.identity = authorization.identity
	p.username = authorization.username
	p.queue = s.options.NewOutboundQueue(func(buffers []*buf.Buffer) {
		rejected, _ := session.writePackets(buffers)
		if len(rejected) > 0 && s.ctx.Err() == nil {
			s.options.OnRejectedPackets(rejected)
		}
	})
	s.routes.register(p.addresses, serverRoute{queue: p.queue, session: session})
	p.attach(session)
	s.sessions.add(p.identity, p)
	s.removeHalfOpen(p)
	h.channel.write(h.path, h.channel.lastResponse.packets)
	s.logger.InfoContext(s.ctx, "IKEv2 peer", describePeer(" ", h.path.traits().peer), " authenticated as ", p.identity, ", assigned ", strings.Join(common.Map(p.addresses, netip.Prefix.String), " "))
	return session, nil
}
