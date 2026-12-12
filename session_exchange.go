package ikev2

import (
	"bytes"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type exchangePriority uint8

const (
	exchangePriorityMobility exchangePriority = iota
	exchangePriorityDelete
	exchangePriorityRekey
	exchangePriorityDPD
)

type localExchange interface {
	priority() exchangePriority
	target() *ikeSA
	request(s *peerSession, sa *ikeSA, now time.Duration) (exchangeType, []payloadBody, error)
	response(s *peerSession, sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error
	failed(s *peerSession, sa *ikeSA, err error) error
}

type redirectedExchange interface {
	requestPath(s *peerSession, sa *ikeSA) ikePath
}

type sentExchange interface {
	sent(s *peerSession, sa *ikeSA)
}

type retransmittingExchange interface {
	retransmit(s *peerSession, sa *ikeSA, now time.Duration) error
}

func (s *peerSession) enqueue(exchange localExchange) {
	if slices.Contains(s.queue, exchange) {
		return
	}
	s.queue = append(s.queue, exchange)
}

func (s *peerSession) dequeue(exchange localExchange) bool {
	index := slices.Index(s.queue, exchange)
	if index < 0 {
		return false
	}
	s.queue = slices.Delete(s.queue, index, index+1)
	return true
}

func (s *peerSession) exchangeTarget(exchange localExchange) *ikeSA {
	target := exchange.target()
	if target == nil {
		return s.ike
	}
	return target
}

func (s *peerSession) dispatch(now time.Duration) error {
	for {
		selected := -1
		for index, exchange := range s.queue {
			sa := s.exchangeTarget(exchange)
			if sa.inflight != nil || sa.channel.pending != nil {
				continue
			}
			if selected < 0 || exchange.priority() < s.queue[selected].priority() {
				selected = index
			}
		}
		if selected < 0 {
			return nil
		}
		exchange := s.queue[selected]
		s.queue = slices.Delete(s.queue, selected, selected+1)
		sa := s.exchangeTarget(exchange)
		if sa.peerDeleted || !slices.Contains(s.ikeSAs, sa) {
			err := exchange.failed(s, sa, errIKESARemoved)
			if err != nil {
				return err
			}
			continue
		}
		exchangeType, payloads, err := exchange.request(s, sa, now)
		if err != nil {
			return err
		}
		if exchangeType == 0 {
			continue
		}
		if redirected, isRedirected := exchange.(redirectedExchange); isRedirected {
			_, err = sa.channel.sendRequestVia(exchangeType, payloads, redirected.requestPath(s, sa), s.clock.at(now))
		} else {
			_, err = sa.channel.sendRequest(exchangeType, payloads, s.clock.at(now))
		}
		if err != nil {
			return E.Cause(err, "send IKE request")
		}
		sa.inflight = exchange
		if hook, isSent := exchange.(sentExchange); isSent {
			hook.sent(s, sa)
		}
	}
}

func (s *peerSession) retransmit(now time.Duration, track func(time.Duration)) error {
	for _, sa := range slices.Clone(s.ikeSAs) {
		exchange := sa.inflight
		if exchange == nil {
			continue
		}
		deadline, _ := sa.channel.retransmitDeadline()
		if now < s.clock.offset(deadline) {
			continue
		}
		var err error
		if custom, isCustom := exchange.(retransmittingExchange); isCustom {
			err = custom.retransmit(s, sa, now)
		} else {
			err = sa.channel.retransmit(s.clock.at(now))
		}
		if err == nil {
			continue
		}
		sa.inflight = nil
		if sa.peerDeleted {
			err = errIKESARemoved
		}
		err = exchange.failed(s, sa, err)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *peerSession) logWriteError(err error) {
	s.logger.DebugContext(s.ctx, "write IKE message: ", err)
}

type dpdExchange struct{}

func (s *peerSession) startDPD() {
	if s.dpd != nil {
		return
	}
	s.dpd = &dpdExchange{}
	s.enqueue(s.dpd)
}

func (e *dpdExchange) priority() exchangePriority {
	return exchangePriorityDPD
}

func (e *dpdExchange) target() *ikeSA {
	return nil
}

func (e *dpdExchange) request(s *peerSession, sa *ikeSA, now time.Duration) (exchangeType, []payloadBody, error) {
	var payloads []payloadBody
	if s.originalInitiator && s.mobike && s.path.traits().datagram {
		payloads = buildPathNATDetectionPayloads(sa.channel.initiatorSPI, sa.channel.responderSPI, s.path)
	}
	return exchangeTypeInformational, payloads, nil
}

func (e *dpdExchange) response(s *peerSession, sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error {
	s.dpd = nil
	if s.originalInitiator && s.mobike && sa == s.ike {
		s.observeNATMapping(sa, inbound.message.payloads, now)
	}
	return nil
}

func (e *dpdExchange) failed(s *peerSession, sa *ikeSA, err error) error {
	s.dpd = nil
	if err == errIKESARemoved {
		return nil
	}
	return E.Cause(err, "dead peer detection")
}

func (s *peerSession) observeNATMapping(sa *ikeSA, payloads []payloadBody, now time.Duration) {
	traits := s.path.traits()
	supported, localBehindNAT, _ := detectNAT(sa.channel.initiatorSPI, sa.channel.responderSPI, payloads, traits.local, traits.peer)
	if supported {
		if localBehindNAT && !s.localBehindNAT {
			s.keepaliveAt = now + natKeepaliveInterval
		}
		s.localBehindNAT = localBehindNAT
	}
	destination := findNotification(payloads, notificationTypeNATDetectionDestinationIP)
	if destination == nil {
		return
	}
	if sa.natHash != nil && !bytes.Equal(sa.natHash, destination.data) {
		s.logger.InfoContext(s.ctx, "NAT mapping changed, updating IKE SA addresses")
		s.startMobilityUpdate(false)
	}
	sa.natHash = bytes.Clone(destination.data)
}
