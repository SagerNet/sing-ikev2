package ikev2

import (
	"context"
	"math/rand/v2"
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

const (
	sessionInboxPacketLimit = 256
	sessionInboxByteLimit   = 128 * 1024
	childSADeleteOverlap    = 5 * time.Second
	childSARekeyFallback    = 90 * time.Second
	ikeSADeleteGrace        = 20 * time.Second
	ikeSARekeyFallback      = 90 * time.Second
	followupFailureLimit    = 3
	rekeyGroupRetryLimit    = 5
	defaultDPDInterval      = 120 * time.Second
	defaultChildHardLimit   = 2 * time.Hour
	defaultIKEHardLimit     = 4 * time.Hour
	defaultRetransmitDelay  = 500 * time.Millisecond
	defaultRetransmitStages = 7
	clientLivenessTimeout   = 20 * time.Second
	livenessProbeTimeout    = 3 * time.Second
	natKeepaliveInterval    = 20 * time.Second
)

var (
	errSessionClosed     = E.New("IKEv2 session is closed")
	errPeerDeletedIKESA  = E.New("peer deleted the IKE SA")
	errChildSADeleted    = E.New("peer deleted the Child SA")
	errIKESARemoved      = E.New("IKE SA was removed")
	errPeerUnreachable   = E.New("peer did not answer the liveness probe")
	errMOBIKEUnsupported = E.New("peer does not support MOBIKE")
	errMigrationRefused  = E.New("peer refused the MOBIKE address update")
	errCurrentPathFailed = E.New("IKEv2 path failed")
)

type sessionRuntime struct {
	dpdInterval          time.Duration
	retransmissionDelays []time.Duration
	requestTimeout       time.Duration
	childLifetime        LifetimeOptions
	ikeLifetime          LifetimeOptions
}

func newSessionRuntime(options TimingOptions) (sessionRuntime, error) {
	if options.DPDInterval < 0 {
		return sessionRuntime{}, E.New("negative DPD interval")
	}
	for _, delay := range options.RetransmissionDelays {
		if delay <= 0 {
			return sessionRuntime{}, E.New("non-positive retransmission delay: ", delay)
		}
	}
	runtime := sessionRuntime{
		dpdInterval:          options.DPDInterval,
		retransmissionDelays: options.RetransmissionDelays,
		childLifetime:        options.ChildSALifetime,
		ikeLifetime:          options.IKESALifetime,
	}
	if runtime.dpdInterval == 0 {
		runtime.dpdInterval = defaultDPDInterval
	}
	if len(runtime.retransmissionDelays) == 0 {
		for attempt := range defaultRetransmitStages {
			runtime.retransmissionDelays = append(runtime.retransmissionDelays, defaultRetransmitDelay<<attempt)
		}
	}
	for _, delay := range runtime.retransmissionDelays {
		runtime.requestTimeout += delay
	}
	err := runtime.childLifetime.initialize(defaultChildHardLimit)
	if err != nil {
		return sessionRuntime{}, E.Cause(err, "invalid Child SA lifetime")
	}
	err = runtime.ikeLifetime.initialize(defaultIKEHardLimit)
	if err != nil {
		return sessionRuntime{}, E.Cause(err, "invalid IKE SA lifetime")
	}
	return runtime, nil
}

func (lifetime *LifetimeOptions) initialize(defaultLifetime time.Duration) error {
	if lifetime.Hard < 0 {
		return E.New("negative duration: ", lifetime.Hard)
	}
	if lifetime.Hard == 0 {
		lifetime.Hard = defaultLifetime
	}
	if lifetime.Soft == 0 {
		lifetime.Soft = lifetime.Hard / 2
		if lifetime.MaxJitter == 0 {
			lifetime.MaxJitter = lifetime.Soft / 10
		}
	}
	if lifetime.Soft <= 0 || lifetime.Hard <= lifetime.Soft {
		return E.New("soft lifetime must be positive and shorter than the hard lifetime")
	}
	if lifetime.MaxJitter < 0 || lifetime.MaxJitter >= lifetime.Soft {
		return E.New("lifetime jitter must be non-negative and shorter than the soft lifetime")
	}
	return nil
}

func lifetimeDeadlines(lifetime LifetimeOptions, now time.Time) (time.Time, time.Time) {
	soft := lifetime.Soft
	if lifetime.MaxJitter > 0 {
		soft -= rand.N(lifetime.MaxJitter + 1)
	}
	return now.Add(soft), now.Add(lifetime.Hard)
}

type establishedSeed struct {
	channel                 *ikeChannel
	mobike                  bool
	peerAdditionalAddresses []netip.Addr
	localBehindNAT          bool
	child                   establishedChild
	configuration           TunnelConfiguration
}

type establishedChild struct {
	keys           *childKeyMaterial
	inboundSPI     uint32
	outboundSPI    uint32
	localSelectors []trafficSelector
	peerSelectors  []trafficSelector
}

type peerSessionHooks struct {
	allocateIKESPI       func() uint64
	releaseIKESPI        func(spi uint64)
	allocateChildSPI     func() uint32
	releaseChildSPI      func(spi uint32)
	configurationChanged func(event TunnelConfigurationEvent)
	mobilityRequired     func(err error)
	migrationFinished    func(candidate ikePath, err error)
}

type peerSessionOptions struct {
	ctx     context.Context
	logger  logger.ContextLogger
	runtime sessionRuntime
	policy  *proposalPolicy
	mtu     uint32
	hooks   peerSessionHooks
}

type sessionClock struct {
	epoch time.Time
}

func (c sessionClock) now() time.Duration {
	return max(time.Since(c.epoch), 1)
}

func (c sessionClock) at(offset time.Duration) time.Time {
	return c.epoch.Add(offset)
}

func (c sessionClock) offset(at time.Time) time.Duration {
	return at.Sub(c.epoch)
}

type sessionControlKind uint8

const (
	sessionControlPathFailed sessionControlKind = iota + 1
	sessionControlMigrate
	sessionControlProbe
)

type sessionControl struct {
	kind  sessionControlKind
	path  ikePath
	err   error
	probe func(alive bool)
}

type sessionPacket struct {
	ref    pathRef
	buffer *buf.Buffer
}

type sessionInbox struct {
	access   sync.Mutex
	packets  []sessionPacket
	bytes    int
	controls []sessionControl
	closed   bool
}

type peerSessionStatus struct {
	configuration       TunnelConfiguration
	transport           Transport
	local               netip.AddrPort
	remote              netip.AddrPort
	establishedAt       time.Time
	mobike              bool
	additionalAddresses []netip.Addr
}

type peerSession struct {
	ctx               context.Context
	logger            logger.ContextLogger
	runtime           sessionRuntime
	policy            *proposalPolicy
	configuredMTU     uint32
	hooks             peerSessionHooks
	clock             sessionClock
	originalInitiator bool
	mobike            bool
	establishedAt     time.Time

	writeAccess     sync.Mutex
	inbox           sessionInbox
	wakeup          chan struct{}
	closing         atomic.Bool
	data            atomic.Pointer[dataSnapshot]
	state           atomic.Pointer[peerSessionStatus]
	lastInbound     atomic.Int64
	unansweredSince atomic.Int64
	nextWakeAt      atomic.Int64
	seenPath        atomic.Pointer[pathRef]
	pathMTUHint     atomic.Int64

	ike                 *ikeSA
	ikeSAs              []*ikeSA
	stagedIKE           *ikeSA
	children            saTable
	path                ikePath
	candidate           ikePath
	pathMTU             int
	pathMTULowered      bool
	mtu                 int
	localBehindNAT      bool
	additionalAddresses []netip.Addr
	configuration       TunnelConfiguration
	queue               []localExchange
	dpd                 *dpdExchange
	mobility            *mobilityExchange
	rrc                 *rrcExchange
	childRekey          *childRekeyTx
	ikeRekey            *ikeRekeyTx
	peerRekey           *peerRekeyTx
	childRekeyRetryAt   time.Duration
	ikeRekeyRetryAt     time.Duration
	followupFailures    int
	keepaliveAt         time.Duration
	probes              []func(alive bool)
	probeStart          time.Duration
	probeDeadline       time.Duration
}

func newPeerSession(options peerSessionOptions, seed *establishedSeed) (*peerSession, error) {
	channel := seed.channel
	path := channel.path
	s := &peerSession{
		ctx:                 options.ctx,
		logger:              options.logger,
		runtime:             options.runtime,
		policy:              options.policy,
		configuredMTU:       options.mtu,
		hooks:               options.hooks,
		clock:               sessionClock{epoch: time.Now()},
		originalInitiator:   channel.originalInitiator,
		mobike:              seed.mobike,
		establishedAt:       time.Now(),
		wakeup:              make(chan struct{}, 1),
		path:                path,
		pathMTU:             outerMTU,
		localBehindNAT:      seed.localBehindNAT,
		additionalAddresses: slices.Clone(seed.peerAdditionalAddresses),
		configuration:       seed.configuration,
	}
	now := s.clock.now()
	child, err := s.newChildSA(seed.child.keys, s.originalInitiator, seed.child.inboundSPI, seed.child.outboundSPI, seed.child.localSelectors, seed.child.peerSelectors)
	if err != nil {
		return nil, E.Cause(err, "create initial Child SA")
	}
	channel.adopt(s.runtime.retransmissionDelays, s.logWriteError)
	s.ike = s.newIKESA(channel, now)
	s.ikeSAs = []*ikeSA{s.ike}
	retainPath(path)
	s.lastInbound.Store(int64(now))
	s.keepaliveAt = now + natKeepaliveInterval
	s.configuration.RemoteAddress = path.traits().peer.Addr()
	s.activateChild(child, now)
	s.configuration.MTU = uint32(s.mtu)
	s.updateStatus()
	return s, nil
}

func (s *peerSession) status() *peerSessionStatus {
	return s.state.Load()
}

func (s *peerSession) currentPath() pathRef {
	snapshot := s.data.Load()
	if snapshot == nil {
		return pathRef{}
	}
	return snapshot.ref
}

func (s *peerSession) updateStatus() {
	traits := s.path.traits()
	configuration := s.configuration
	configuration.Addresses = slices.Clone(configuration.Addresses)
	configuration.Routes = slices.Clone(configuration.Routes)
	configuration.DNS = slices.Clone(configuration.DNS)
	configuration.SplitDNSDomains = slices.Clone(configuration.SplitDNSDomains)
	if s.mtu != 0 {
		configuration.MTU = uint32(s.mtu)
	}
	configuration.RemoteAddress = traits.peer.Addr()
	s.state.Store(&peerSessionStatus{
		configuration:       configuration,
		transport:           traits.transport,
		local:               traits.local,
		remote:              traits.peer,
		establishedAt:       s.establishedAt,
		mobike:              s.mobike,
		additionalAddresses: slices.Clone(s.additionalAddresses),
	})
}

func (s *peerSession) notifyConfiguration(reason TunnelConfigurationEventReason) {
	current := s.status().configuration
	if current.MTU == s.configuration.MTU && current.RemoteAddress == s.configuration.RemoteAddress {
		return
	}
	s.configuration.MTU = current.MTU
	s.configuration.RemoteAddress = current.RemoteAddress
	if s.hooks.configurationChanged != nil {
		s.hooks.configurationChanged(TunnelConfigurationEvent{Reason: reason, Configuration: current})
	}
}

func (s *peerSession) wake() {
	select {
	case s.wakeup <- struct{}{}:
	default:
	}
}

func (s *peerSession) close() {
	if s.closing.Swap(true) {
		return
	}
	s.wake()
}

func (s *peerSession) receiveIKE(ref pathRef, buffer *buf.Buffer) {
	length := buffer.Len()
	s.inbox.access.Lock()
	if s.inbox.closed || len(s.inbox.packets) >= sessionInboxPacketLimit || s.inbox.bytes+length > sessionInboxByteLimit {
		s.inbox.access.Unlock()
		buffer.Release()
		return
	}
	s.inbox.packets = append(s.inbox.packets, sessionPacket{ref: ref, buffer: buffer})
	s.inbox.bytes += length
	s.inbox.access.Unlock()
	s.wake()
}

func (s *peerSession) pushControl(control sessionControl) bool {
	s.inbox.access.Lock()
	if s.inbox.closed {
		s.inbox.access.Unlock()
		return false
	}
	s.inbox.controls = append(s.inbox.controls, control)
	s.inbox.access.Unlock()
	s.wake()
	return true
}

func (s *peerSession) pathFailed(path ikePath, err error) {
	s.pushControl(sessionControl{kind: sessionControlPathFailed, path: path, err: err})
}

func (s *peerSession) migrate(candidate ikePath) {
	if !s.pushControl(sessionControl{kind: sessionControlMigrate, path: candidate}) {
		s.hooks.migrationFinished(candidate, errSessionClosed)
	}
}

func (s *peerSession) probe(done func(alive bool)) {
	if !s.pushControl(sessionControl{kind: sessionControlProbe, probe: done}) {
		done(false)
	}
}

func (s *peerSession) takeInbox() ([]sessionPacket, []sessionControl) {
	s.inbox.access.Lock()
	defer s.inbox.access.Unlock()
	packets, controls := s.inbox.packets, s.inbox.controls
	s.inbox.packets, s.inbox.controls, s.inbox.bytes = nil, nil, 0
	return packets, controls
}

func (s *peerSession) run() error {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	done := s.ctx.Done()
	for {
		if s.closing.Load() || s.ctx.Err() != nil {
			return s.finish(nil)
		}
		err := s.handleInbox()
		if err != nil {
			return s.finish(err)
		}
		now := s.clock.now()
		next, err := s.maintain(now)
		if err != nil {
			return s.finish(err)
		}
		s.nextWakeAt.Store(int64(next))
		if s.originalInitiator {
			if unanswered := time.Duration(s.unansweredSince.Load()); unanswered != 0 {
				if livenessAt := unanswered + clientLivenessTimeout; livenessAt < next {
					next = livenessAt
					s.nextWakeAt.Store(int64(next))
				}
			}
		}
		timer.Reset(max(next-s.clock.now(), 0))
		select {
		case <-done:
			return s.finish(nil)
		case <-s.wakeup:
		case <-timer.C:
		}
	}
}

func (s *peerSession) handleInbox() error {
	packets, controls := s.takeInbox()
	for index, packet := range packets {
		err := s.handleIKE(packet.ref, packet.buffer)
		packet.buffer.Release()
		if err != nil {
			for _, remaining := range packets[index+1:] {
				remaining.buffer.Release()
			}
			return err
		}
	}
	for _, control := range controls {
		var err error
		switch control.kind {
		case sessionControlPathFailed:
			err = s.handlePathFailed(control.path, control.err)
		case sessionControlMigrate:
			s.handleMigrate(control.path)
		case sessionControlProbe:
			s.startProbe(control.probe)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *peerSession) finish(cause error) error {
	if cause == nil || !E.IsMulti(cause, errPeerDeletedIKESA, errRetransmissionExhausted, errPeerUnreachable, errCurrentPathFailed) {
		s.sendFinalDelete()
	}
	s.data.Store(nil)
	s.inbox.access.Lock()
	s.inbox.closed = true
	packets, controls := s.inbox.packets, s.inbox.controls
	s.inbox.packets, s.inbox.controls = nil, nil
	s.inbox.access.Unlock()
	for _, packet := range packets {
		packet.buffer.Release()
	}
	for _, control := range controls {
		switch control.kind {
		case sessionControlProbe:
			control.probe(false)
		case sessionControlMigrate:
			s.hooks.migrationFinished(control.path, errSessionClosed)
		}
	}
	s.resolveProbes(false)
	if s.candidate != nil {
		candidate := s.candidate
		s.candidate = nil
		releasePath(candidate)
		s.hooks.migrationFinished(candidate, errSessionClosed)
	}
	for _, sa := range s.ikeSAs {
		s.releaseIKESPI(sa.channel.localSPI())
	}
	s.ikeSAs = nil
	for _, child := range s.children.children {
		s.releaseChildSPI(child.esp.inboundSPI)
	}
	s.children.children = nil
	if s.childRekey != nil {
		s.releaseChildSPI(s.childRekey.inboundSPI)
	}
	if s.ikeRekey != nil {
		s.releaseIKESPI(s.ikeRekey.localSPI)
	}
	if s.peerRekey != nil {
		s.releaseChildSPI(s.peerRekey.inboundSPI)
		s.releaseIKESPI(s.peerRekey.localSPI)
	}
	releasePath(s.path)
	if cause != nil {
		s.logger.DebugContext(s.ctx, "IKEv2 session ended: ", cause)
	}
	return cause
}

func (s *peerSession) sendFinalDelete() {
	err := s.ike.channel.sendFinalRequest(exchangeTypeInformational, []payloadBody{&deletePayload{protocolID: protocolIDIKE}})
	if err != nil {
		s.logger.DebugContext(s.ctx, "send IKE SA delete: ", err)
	}
}

func (s *peerSession) markInbound(now time.Duration) {
	for {
		previous := s.lastInbound.Load()
		if int64(now) <= previous || s.lastInbound.CompareAndSwap(previous, int64(now)) {
			break
		}
	}
	s.unansweredSince.Store(0)
}

func (s *peerSession) handleIKE(ref pathRef, buffer *buf.Buffer) error {
	packet := buffer.Bytes()
	header, err := parseIKEHeader(packet)
	if err != nil {
		s.logger.DebugContext(s.ctx, "discard invalid IKE message: ", err)
		return nil
	}
	if header.exchangeType == exchangeTypeIKESAInit {
		return nil
	}
	sa := s.findIKESA(header)
	if sa == nil {
		return nil
	}
	now := s.clock.now()
	path := ref.path()
	inbound := sa.channel.receive(packet, header, path, s.clock.at(now))
	if inbound.authenticated {
		s.markInbound(now)
	}
	switch inbound.kind {
	case ikeChannelInboundResponse:
		return s.handleResponse(sa, inbound, now)
	case ikeChannelInboundRequest:
		return s.handleRequest(sa, inbound, now)
	case ikeChannelInboundMalformedRequest:
		notification := &notifyPayload{notificationType: notificationTypeInvalidSyntax}
		if criticalError, isCritical := E.Cast[*unsupportedCriticalPayloadError](inbound.syntaxError); isCritical {
			notification = &notifyPayload{notificationType: notificationTypeUnsupportedCriticalPayload, data: []byte{byte(criticalError.payloadType)}}
		}
		_, err = sa.channel.respond(inbound.header, []payloadBody{notification}, inbound.path)
		return err
	case ikeChannelInboundRetransmittedRequest:
		if !s.originalInitiator && s.mobike && !samePath(inbound.path, s.path) {
			s.requestReturnRoutability(inbound.path, now)
		}
		return nil
	default:
		if inbound.err != nil {
			s.logger.TraceContext(s.ctx, "discard IKE message: ", inbound.err)
		}
		return nil
	}
}

func (s *peerSession) handleRequest(sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error {
	message := inbound.message
	var (
		payloads []payloadBody
		after    func() error
		err      error
	)
	switch message.header.exchangeType {
	case exchangeTypeCreateChildSA:
		payloads, after, err = s.handleCreateChildSARequest(sa, message, now)
	case exchangeTypeIKEFollowupKE:
		payloads, after, err = s.handleFollowupRequest(sa, message, now)
	case exchangeTypeInformational:
		payloads, after, err = s.handleInformationalRequest(sa, message, inbound.path, now)
	default:
		payloads = []payloadBody{&notifyPayload{notificationType: notificationTypeInvalidSyntax}}
	}
	if err != nil {
		return err
	}
	_, err = sa.channel.respond(message.header, payloads, inbound.path)
	if err != nil {
		return E.Cause(err, "respond to IKE request")
	}
	if after != nil {
		err = after()
		if err != nil {
			return err
		}
	}
	if !s.originalInitiator && sa == s.ike && !samePath(inbound.path, s.path) && message.header.exchangeType != exchangeTypeInformational {
		s.peerPathSeen(inbound.path, now)
	}
	return nil
}

func (s *peerSession) handleResponse(sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error {
	exchange := sa.inflight
	if exchange == nil {
		return nil
	}
	sa.inflight = nil
	return exchange.response(s, sa, inbound, now)
}

func (s *peerSession) handlePathFailed(path ikePath, err error) error {
	if s.candidate != nil && samePath(path, s.candidate) {
		s.abandonCandidate(err)
		return nil
	}
	if !samePath(path, s.path) {
		return nil
	}
	if !s.mobike {
		return E.Errors(errCurrentPathFailed, err)
	}
	if s.originalInitiator {
		s.hooks.mobilityRequired(err)
	}
	return nil
}

func (s *peerSession) setPath(path ikePath) {
	previous := s.path
	retainPath(path)
	s.path = path
	for _, sa := range s.ikeSAs {
		err := sa.channel.rebindPath(path)
		if err != nil {
			s.logger.DebugContext(s.ctx, "rebind IKE path: ", err)
		}
	}
	s.pathMTULowered = false
	s.pathMTUHint.Store(0)
	s.updateDataPlane()
	releasePath(previous)
}

func (s *peerSession) maintain(now time.Duration) (time.Duration, error) {
	next := now + time.Hour
	track := func(deadline time.Duration) {
		if deadline != 0 && deadline < next {
			next = deadline
		}
	}
	err := s.applyDataPlaneSignals(now)
	if err != nil {
		return 0, err
	}
	err = s.expireChildren(now)
	if err != nil {
		return 0, err
	}
	err = s.expireIKESAs(now)
	if err != nil {
		return 0, err
	}
	for _, child := range s.children.children {
		track(child.deadline)
	}
	for _, sa := range s.ikeSAs {
		if sa != s.ike {
			track(sa.retireAt)
		}
	}
	track(s.ike.hardAt)
	track(s.children.active().hardAt)
	if s.peerRekey != nil {
		if now >= s.peerRekey.deadline {
			s.dropPeerRekey()
		} else {
			track(s.peerRekey.deadline)
		}
	}
	if len(s.probes) != 0 {
		if s.lastInbound.Load() > int64(s.probeStart) {
			s.resolveProbes(true)
		} else if now >= s.probeDeadline {
			return 0, errPeerUnreachable
		} else {
			track(s.probeDeadline)
		}
	}
	err = s.retransmit(now, track)
	if err != nil {
		return 0, err
	}
	track(s.scheduleRekeys(now))
	track(s.scheduleLiveness(now))
	track(s.sendKeepalive(now))
	err = s.dispatch(now)
	if err != nil {
		return 0, err
	}
	for _, sa := range s.ikeSAs {
		if sa.inflight != nil {
			deadline, _ := sa.channel.retransmitDeadline()
			track(s.clock.offset(deadline))
		}
	}
	return next, nil
}

func (s *peerSession) sendKeepalive(now time.Duration) time.Duration {
	traits := s.path.traits()
	if !s.localBehindNAT || !traits.datagram || !traits.encapsulated {
		return 0
	}
	if now >= s.keepaliveAt {
		s.keepaliveAt = now + natKeepaliveInterval
		err := writePathKeepalive(s.path)
		if err != nil {
			s.logger.DebugContext(s.ctx, "write NAT keepalive: ", err)
		}
	}
	return s.keepaliveAt
}

func (s *peerSession) scheduleLiveness(now time.Duration) time.Duration {
	if s.dpd != nil || s.mobility != nil || s.candidate != nil {
		return 0
	}
	lastInbound := time.Duration(s.lastInbound.Load())
	deadline := lastInbound + s.runtime.dpdInterval
	if s.originalInitiator {
		unanswered := time.Duration(s.unansweredSince.Load())
		if unanswered != 0 {
			deadline = min(deadline, unanswered+clientLivenessTimeout)
		}
	}
	if now < deadline {
		return deadline
	}
	if s.ike.inflight != nil || slices.ContainsFunc(s.queue, func(exchange localExchange) bool {
		target := exchange.target()
		return target == nil || target == s.ike
	}) {
		return 0
	}
	s.startDPD()
	return 0
}

func (s *peerSession) startProbe(done func(alive bool)) {
	if len(s.probes) == 0 {
		now := s.clock.now()
		s.probeStart = now
		s.probeDeadline = now + min(livenessProbeTimeout, s.runtime.requestTimeout)
		if s.dpd == nil {
			s.startDPD()
		}
	}
	s.probes = append(s.probes, done)
}

func (s *peerSession) resolveProbes(alive bool) {
	probes := s.probes
	s.probes = nil
	for _, done := range probes {
		done(alive)
	}
}

func notificationPayloads(notification notificationType) []payloadBody {
	return []payloadBody{&notifyPayload{notificationType: notification}}
}

func findNotification(payloads []payloadBody, notification notificationType) *notifyPayload {
	found, _ := common.Find(payloads, func(payload payloadBody) bool {
		body, isNotification := payload.(*notifyPayload)
		return isNotification && body.notificationType == notification
	}).(*notifyPayload)
	return found
}

func errorNotification(payloads []payloadBody) *notifyPayload {
	found, _ := common.Find(payloads, func(payload payloadBody) bool {
		body, isNotification := payload.(*notifyPayload)
		return isNotification && body.notificationType.isError()
	}).(*notifyPayload)
	return found
}
