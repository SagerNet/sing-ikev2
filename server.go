package ikev2

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const serverHandshakeTimeout = 30 * time.Second

type Server struct {
	ctx             context.Context
	cancel          context.CancelFunc
	logger          logger.ContextLogger
	options         ServerOptions
	profile         *responderProfile
	runtime         sessionRuntime
	pool            *serverIPPool
	routes          serverRouteRegistry
	sessions        serverSessionRegistry
	cookies         cookieSecret
	incoming        dataPacketQueue[ServerDataBuffer]
	lifecycleAccess sync.Mutex
	closed          bool
	started         atomic.Bool
	transport       *serverTransport
	frontHeadroom   int
	rearHeadroom    int
	dispatchAccess  sync.RWMutex
	ikeSPIs         map[uint64]*serverPeer
	childSPIs       map[uint32]*serverPeer
	peerAccess      sync.Mutex
	halfOpen        map[serverHalfOpenKey]*serverPeer
	halfOpenSources map[netip.Addr]int
	peerWait        sync.WaitGroup
}

func NewServer(options ServerOptions) (*Server, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.IncomingPacketHeadroom == nil {
		options.IncomingPacketHeadroom = func() int { return 0 }
	}
	if options.NewOutboundQueue == nil {
		return nil, E.New("missing outbound queue constructor")
	}
	if options.OnRejectedPackets == nil {
		options.OnRejectedPackets = func([]RejectedPacket) {}
	}
	policy, err := newProposalPolicy(options.IKEProposals, options.ESPProposals, options.PostQuantum)
	if err != nil {
		return nil, err
	}
	profile, err := newResponderProfile(options, policy)
	if err != nil {
		return nil, err
	}
	runtime, err := newSessionRuntime(options.Timing)
	if err != nil {
		return nil, E.Cause(err, "validate timing options")
	}
	pool, err := newServerIPPool(options.AddressPools, options.LocalAddress, options.UserAddressPools)
	if err != nil {
		return nil, err
	}
	frontHeadroom, rearHeadroom := options.DataPacketHeadroom()
	ctx, cancel := context.WithCancel(options.Context)
	return &Server{
		ctx:             ctx,
		cancel:          cancel,
		logger:          options.Logger,
		options:         options,
		profile:         profile,
		runtime:         runtime,
		pool:            pool,
		routes:          serverRouteRegistry{routes: make(map[netip.Addr]serverRoute)},
		sessions:        serverSessionRegistry{identities: make(map[string][]*serverPeer)},
		incoming:        make(dataPacketQueue[ServerDataBuffer], dataPacketQueueSize),
		frontHeadroom:   frontHeadroom,
		rearHeadroom:    rearHeadroom,
		ikeSPIs:         make(map[uint64]*serverPeer),
		childSPIs:       make(map[uint32]*serverPeer),
		halfOpen:        make(map[serverHalfOpenKey]*serverPeer),
		halfOpenSources: make(map[netip.Addr]int),
	}, nil
}

func (s *Server) Start(transport ServerTransportOptions) error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.closed {
		return ErrServerClosed
	}
	if s.transport != nil {
		return E.New("IKEv2 server is already started")
	}
	serverTransport, err := newServerTransport(s.ctx, s.logger, transport, pathReadOptions{
		incomingHeadroom: s.options.IncomingPacketHeadroom,
		mtu:              s.options.MTU,
	}, s)
	if err != nil {
		return err
	}
	s.transport = serverTransport
	s.started.Store(true)
	serverTransport.start()
	return nil
}

func (s *Server) Close() error {
	s.lifecycleAccess.Lock()
	if s.closed {
		s.lifecycleAccess.Unlock()
		return nil
	}
	s.closed = true
	transport := s.transport
	s.lifecycleAccess.Unlock()
	s.peerAccess.Lock()
	s.cancel()
	s.peerAccess.Unlock()
	s.peerWait.Wait()
	var err error
	if transport != nil {
		err = transport.close()
	}
	s.incoming.drain()
	return err
}

func (s *Server) Contains(address netip.Addr) bool {
	return s.pool.contains(address)
}

type ServerDataBuffer struct {
	*buf.Buffer
	Username string
}

func (s *Server) ReadDataPackets(ctx context.Context) ([]*buf.Buffer, error) {
	packets, err := s.ReadDataPacketsWithUsers(ctx)
	if err != nil {
		return nil, err
	}
	return common.Map(packets, func(packet ServerDataBuffer) *buf.Buffer {
		return packet.Buffer
	}), nil
}

func (s *Server) ReadDataPacketsWithUsers(ctx context.Context) ([]ServerDataBuffer, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, ErrServerClosed
	case buffer := <-s.incoming:
		return s.incoming.batch(buffer), nil
	}
}

func (s *Server) RouteOutbound(packet []byte) OutboundQueue {
	if s.ctx.Err() != nil || !s.started.Load() {
		return nil
	}
	_, destination, err := sourceAndDestinationFromIPPacket(packet)
	if err != nil {
		return nil
	}
	route := s.routes.lookup(destination)
	if route.session == nil || route.session.data.Load() == nil {
		return nil
	}
	return route.queue
}

func (s *Server) WriteDataPacketsByDestination(packets [][]byte) ([]RejectedPacket, error) {
	if s.ctx.Err() != nil {
		return nil, ErrServerClosed
	}
	if !s.started.Load() {
		return nil, E.New("IKEv2 server is not started")
	}
	if len(packets) == 0 {
		return nil, nil
	}
	return s.WriteDataPacketBuffersByDestination(newDataPacketBuffers(packets, s.frontHeadroom, s.rearHeadroom))
}

func (s *Server) WriteDataPacketBuffersByDestination(buffers []*buf.Buffer) ([]RejectedPacket, error) {
	if s.ctx.Err() != nil {
		buf.ReleaseMulti(buffers)
		return nil, ErrServerClosed
	}
	if !s.started.Load() {
		buf.ReleaseMulti(buffers)
		return nil, E.New("IKEv2 server is not started")
	}
	var (
		rejected []RejectedPacket
		queue    OutboundQueue
		batch    []*buf.Buffer
	)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		queue.WriteBuffers(batch)
		batch = nil
	}
	for _, buffer := range buffers {
		packet := buffer.Bytes()
		source, destination, err := sourceAndDestinationFromIPPacket(packet)
		if err != nil {
			buffer.Release()
			continue
		}
		route := s.routes.lookup(destination)
		var snapshot *dataSnapshot
		if route.session != nil {
			snapshot = route.session.data.Load()
		}
		if snapshot == nil || !addressRangesContain(snapshot.peerRanges, destination) {
			flush()
			rejected = append(rejected, RejectedPacket{Reason: PacketRejectNoRoute, Packet: bytes.Clone(packet)})
			buffer.Release()
			continue
		}
		if !addressRangesContain(snapshot.localRanges, source) {
			buffer.Release()
			continue
		}
		if len(packet) > snapshot.mtu {
			flush()
			rejected = append(rejected, RejectedPacket{Reason: PacketRejectTooBig, MTU: uint32(snapshot.mtu), Packet: bytes.Clone(packet)})
			buffer.Release()
			continue
		}
		if route.queue != queue {
			flush()
			queue = route.queue
		}
		batch = append(batch, buffer)
	}
	flush()
	return rejected, nil
}

type serverRoute struct {
	queue   OutboundQueue
	session *peerSession
}

type serverRouteRegistry struct {
	access sync.RWMutex
	routes map[netip.Addr]serverRoute
}

func (r *serverRouteRegistry) register(addresses []netip.Prefix, route serverRoute) {
	r.access.Lock()
	defer r.access.Unlock()
	for _, address := range addresses {
		r.routes[address.Addr()] = route
	}
}

func (r *serverRouteRegistry) unregister(addresses []netip.Prefix) {
	r.access.Lock()
	defer r.access.Unlock()
	for _, address := range addresses {
		delete(r.routes, address.Addr())
	}
}

func (r *serverRouteRegistry) lookup(destination netip.Addr) serverRoute {
	r.access.RLock()
	defer r.access.RUnlock()
	return r.routes[destination]
}

type serverSessionRegistry struct {
	access     sync.Mutex
	identities map[string][]*serverPeer
}

func (r *serverSessionRegistry) add(identity string, peer *serverPeer) {
	r.access.Lock()
	defer r.access.Unlock()
	r.identities[identity] = append(r.identities[identity], peer)
}

func (r *serverSessionRegistry) remove(identity string, peer *serverPeer) {
	r.access.Lock()
	defer r.access.Unlock()
	peers := slices.DeleteFunc(r.identities[identity], func(candidate *serverPeer) bool {
		return candidate == peer
	})
	if len(peers) == 0 {
		delete(r.identities, identity)
	} else {
		r.identities[identity] = peers
	}
}

func (r *serverSessionRegistry) initialContact(identity string, path pathRef, settled func()) int {
	r.access.Lock()
	peers := slices.Clone(r.identities[identity])
	r.access.Unlock()
	for _, peer := range peers {
		session := peer.peer.Load()
		if session.currentPath() == path {
			session.close()
			peer.onFinished(settled)
			continue
		}
		session.probe(func(alive bool) {
			if alive {
				settled()
			} else {
				peer.onFinished(settled)
			}
		})
	}
	return len(peers)
}
