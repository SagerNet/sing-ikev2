package ikev2

import (
	"slices"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type childSAState uint8

const (
	childSAInboundStaged childSAState = iota + 1
	childSAActive
	childSADraining
)

type childSA struct {
	state          childSAState
	esp            *espSA
	suite          childCryptoSuite
	localSelectors []trafficSelector
	peerSelectors  []trafficSelector
	softAt         time.Duration
	hardAt         time.Duration
	deadline       time.Duration
	redundant      bool
}

type saTable struct {
	children []*childSA
}

func (t *saTable) active() *childSA {
	return common.Find(t.children, func(child *childSA) bool {
		return child.state == childSAActive
	})
}

func (t *saTable) staged() *childSA {
	staged := common.Filter(t.children, func(child *childSA) bool {
		return child.state == childSAInboundStaged
	})
	if len(staged) == 0 {
		return nil
	}
	preferred := common.Find(staged, func(child *childSA) bool {
		return !child.redundant
	})
	if preferred != nil {
		return preferred
	}
	return staged[0]
}

func (t *saTable) byOutboundSPI(spi uint32) *childSA {
	return common.Find(t.children, func(child *childSA) bool {
		return child.esp.outboundSPI == spi
	})
}

func (s *peerSession) newChildSA(keys *childKeyMaterial, localIsExchangeInitiator bool, inboundSPI uint32, outboundSPI uint32, localSelectors []trafficSelector, peerSelectors []trafficSelector) (*childSA, error) {
	association, err := newESPSA(keys, localIsExchangeInitiator, inboundSPI, outboundSPI, s.wake)
	if err != nil {
		return nil, err
	}
	return &childSA{
		esp:            association,
		suite:          keys.suite,
		localSelectors: localSelectors,
		peerSelectors:  peerSelectors,
	}, nil
}

func (s *peerSession) activateChild(child *childSA, now time.Duration) {
	previous := s.children.active()
	if previous != nil && previous != child {
		previous.state = childSADraining
		previous.deadline = now + childSARekeyFallback
	}
	if !slices.Contains(s.children.children, child) {
		s.children.children = append(s.children.children, child)
	}
	child.state = childSAActive
	child.redundant = false
	child.deadline = 0
	soft, hard := lifetimeDeadlines(s.runtime.childLifetime, s.clock.at(now))
	child.softAt, child.hardAt = s.clock.offset(soft), s.clock.offset(hard)
	s.childRekeyRetryAt = 0
	s.updateDataPlane()
}

func (s *peerSession) stageChild(child *childSA, redundant bool, now time.Duration) {
	child.state = childSAInboundStaged
	child.redundant = redundant
	child.deadline = now + childSARekeyFallback
	s.children.children = append(s.children.children, child)
	s.updateDataPlane()
}

func (s *peerSession) drainChild(child *childSA, deadline time.Duration) {
	if child.state == childSADraining && child.deadline != 0 && child.deadline <= deadline {
		return
	}
	if !slices.Contains(s.children.children, child) {
		s.children.children = append(s.children.children, child)
	}
	child.state = childSADraining
	child.deadline = deadline
	s.updateDataPlane()
}

func (s *peerSession) removeChild(child *childSA) {
	index := slices.Index(s.children.children, child)
	if index < 0 {
		return
	}
	s.children.children = slices.Delete(s.children.children, index, index+1)
	s.releaseChildSPI(child.esp.inboundSPI)
}

func (s *peerSession) expireChildren(now time.Duration) error {
	for _, child := range slices.Clone(s.children.children) {
		if child.deadline == 0 || now < child.deadline {
			continue
		}
		switch child.state {
		case childSAInboundStaged:
			if !child.redundant {
				s.logger.DebugContext(s.ctx, "peer did not delete the rekeyed Child SA, switching to the new Child SA")
				s.activateChild(child, now)
				s.notifyConfiguration(TunnelConfigurationEventPathMTU)
				continue
			}
			s.removeChild(child)
		case childSADraining:
			s.removeChild(child)
		}
	}
	active := s.children.active()
	if active == nil {
		return errChildSADeleted
	}
	if now >= active.hardAt {
		return E.New("Child SA reached its hard lifetime")
	}
	return nil
}

func (s *peerSession) peerDeletedChild(child *childSA, now time.Duration) error {
	wasActive := child.state == childSAActive
	s.drainChild(child, now+childSADeleteOverlap)
	if !wasActive {
		return nil
	}
	replacement := s.children.staged()
	if replacement == nil {
		return errChildSADeleted
	}
	s.activateChild(replacement, now)
	s.notifyConfiguration(TunnelConfigurationEventPathMTU)
	return nil
}

func (s *peerSession) allocateChildSPI() uint32 {
	if s.hooks.allocateChildSPI != nil {
		return s.hooks.allocateChildSPI()
	}
	return generateChildSPI()
}

func (s *peerSession) releaseChildSPI(spi uint32) {
	if spi != 0 && s.hooks.releaseChildSPI != nil {
		s.hooks.releaseChildSPI(spi)
	}
}

func (s *peerSession) allocateIKESPI() uint64 {
	if s.hooks.allocateIKESPI != nil {
		return s.hooks.allocateIKESPI()
	}
	return generateIKESPI()
}

func (s *peerSession) releaseIKESPI(spi uint64) {
	if spi != 0 && s.hooks.releaseIKESPI != nil {
		s.hooks.releaseIKESPI(spi)
	}
}

type ikeSA struct {
	channel     *ikeChannel
	inflight    localExchange
	softAt      time.Duration
	hardAt      time.Duration
	retireAt    time.Duration
	natHash     []byte
	peerDeleted bool
}

func (s *peerSession) newIKESA(channel *ikeChannel, now time.Duration) *ikeSA {
	sa := &ikeSA{channel: channel}
	soft, hard := lifetimeDeadlines(s.runtime.ikeLifetime, s.clock.at(now))
	sa.softAt, sa.hardAt = s.clock.offset(soft), s.clock.offset(hard)
	return sa
}

func (s *peerSession) findIKESA(header ikeHeader) *ikeSA {
	return common.Find(s.ikeSAs, func(sa *ikeSA) bool {
		return sa.channel.matches(header)
	})
}

func (s *peerSession) installIKESA(sa *ikeSA, now time.Duration) {
	previous := s.ike
	if !slices.Contains(s.ikeSAs, sa) {
		s.ikeSAs = append(s.ikeSAs, sa)
	}
	if previous != nil && previous != sa && previous.retireAt == 0 {
		previous.retireAt = now + ikeSARekeyFallback
	}
	sa.retireAt = 0
	s.ike = sa
	s.ikeRekeyRetryAt = 0
	s.followupFailures = 0
	s.logger.DebugContext(s.ctx, "IKE SA rekeyed")
}

func (s *peerSession) retireIKESA(sa *ikeSA, deadline time.Duration) {
	if !slices.Contains(s.ikeSAs, sa) {
		s.ikeSAs = append(s.ikeSAs, sa)
	}
	if sa.retireAt == 0 || deadline < sa.retireAt {
		sa.retireAt = deadline
	}
}

func (s *peerSession) removeIKESA(sa *ikeSA) error {
	index := slices.Index(s.ikeSAs, sa)
	if index < 0 {
		return nil
	}
	s.ikeSAs = slices.Delete(s.ikeSAs, index, index+1)
	s.releaseIKESPI(sa.channel.localSPI())
	orphaned := s.detachQueuedExchanges(sa)
	if sa.inflight != nil {
		orphaned = append(orphaned, sa.inflight)
		sa.inflight = nil
	}
	return s.failExchanges(sa, orphaned)
}

func (s *peerSession) retirePeerDeletedIKESA(sa *ikeSA, now time.Duration) error {
	sa.peerDeleted = true
	s.retireIKESA(sa, now+ikeSADeleteGrace)
	return s.failExchanges(sa, s.detachQueuedExchanges(sa))
}

func (s *peerSession) detachQueuedExchanges(sa *ikeSA) []localExchange {
	detached := common.Filter(s.queue, func(exchange localExchange) bool {
		return exchange.target() == sa
	})
	s.queue = common.Filter(s.queue, func(exchange localExchange) bool {
		return exchange.target() != sa
	})
	return detached
}

func (s *peerSession) failExchanges(sa *ikeSA, exchanges []localExchange) error {
	for _, exchange := range exchanges {
		err := exchange.failed(s, sa, errIKESARemoved)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *peerSession) expireIKESAs(now time.Duration) error {
	for _, sa := range slices.Clone(s.ikeSAs) {
		if sa == s.ike || sa.retireAt == 0 || now < sa.retireAt {
			continue
		}
		if s.stagedIKE == sa {
			continue
		}
		err := s.removeIKESA(sa)
		if err != nil {
			return err
		}
	}
	if now >= s.ike.hardAt {
		return E.New("IKE SA reached its hard lifetime")
	}
	return nil
}

type dataSnapshot struct {
	outbound    *espSA
	inbound     []*espSA
	localRanges []addressRange
	peerRanges  []addressRange
	mtu         int
	path        ikePath
	ref         pathRef
	overhead    int
}

func (s *peerSession) updateDataPlane() {
	active := s.children.active()
	if active == nil {
		return
	}
	s.mtu = s.computeMTU(active)
	s.data.Store(&dataSnapshot{
		outbound: active.esp,
		inbound: common.Map(s.children.children, func(child *childSA) *espSA {
			return child.esp
		}),
		localRanges: compileTrafficSelectors(active.localSelectors),
		peerRanges:  compileTrafficSelectors(active.peerSelectors),
		mtu:         s.mtu,
		path:        s.path,
		ref:         s.path.ref(),
		overhead:    s.path.traits().overhead,
	})
	s.updateStatus()
}

func (s *peerSession) computeMTU(active *childSA) int {
	traits := s.path.traits()
	initialPathMTU := outerMTU
	if s.configuredMTU != 0 {
		initialPathMTU = max(outerMTU, active.esp.outerMTU(int(s.configuredMTU), traits.overhead))
	}
	if !traits.datagram || !s.pathMTULowered {
		s.pathMTU = initialPathMTU
	}
	mtu := espInnerMTU(s.pathMTU, traits.overhead, active.esp.ivLength, active.esp.icvLength, active.esp.alignment)
	if s.configuredMTU != 0 {
		mtu = min(mtu, int(s.configuredMTU))
	}
	return mtu
}
