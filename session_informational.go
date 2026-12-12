package ikev2

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"
)

const (
	mobikeCookie2Length = 16
	maxRRCPathSwitches  = 4
)

func (s *peerSession) handleInformationalRequest(sa *ikeSA, message *ikeProtectedMessage, path ikePath, now time.Duration) ([]payloadBody, func() error, error) {
	var (
		deleteIKE           bool
		deletedSPIs         [][]byte
		childErr            error
		updateAddresses     bool
		natDetection        bool
		noNATsAllowed       bool
		cookie2             *notifyPayload
		replaceAdditional   bool
		additionalAddresses []netip.Addr
	)
	for _, payload := range message.payloads {
		switch body := payload.(type) {
		case *deletePayload:
			switch body.protocolID {
			case protocolIDIKE:
				deleteIKE = true
			case protocolIDESP:
				for _, encodedSPI := range body.spis {
					child := s.children.byOutboundSPI(binary.BigEndian.Uint32(encodedSPI))
					if child == nil {
						continue
					}
					if s.childRekey == nil || s.childRekey.step != rekeyStepDelete || s.childRekey.deleteTarget != child {
						deletedSPIs = append(deletedSPIs, binary.BigEndian.AppendUint32(nil, child.esp.inboundSPI))
					}
					err := s.peerDeletedChild(child, now)
					if err != nil {
						childErr = err
					}
				}
			}
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeUpdateSAAddresses:
				updateAddresses = true
			case notificationTypeNATDetectionSourceIP, notificationTypeNATDetectionDestinationIP:
				natDetection = true
			case notificationTypeNoNATsAllowed:
				noNATsAllowed = true
			case notificationTypeCookie2:
				cookie2 = body
			case notificationTypeAdditionalIPv4Address:
				replaceAdditional = true
				additionalAddresses = appendUniqueAddress(additionalAddresses, netip.AddrFrom4([4]byte(body.data)))
			case notificationTypeAdditionalIPv6Address:
				replaceAdditional = true
				additionalAddresses = appendUniqueAddress(additionalAddresses, netip.AddrFrom16([16]byte(body.data)).Unmap())
			case notificationTypeNoAdditionalAddresses:
				replaceAdditional = true
				additionalAddresses = nil
			}
		}
	}
	var payloads []payloadBody
	if len(deletedSPIs) != 0 {
		payloads = append(payloads, &deletePayload{protocolID: protocolIDESP, spis: deletedSPIs})
	}
	traits := path.traits()
	natSupported, _, remoteBehindNAT := detectNAT(sa.channel.initiatorSPI, sa.channel.responderSPI, message.payloads, traits.local, traits.peer)
	acceptUpdate := updateAddresses && s.mobike && !s.originalInitiator && sa == s.ike &&
		(!noNATsAllowed || natSupported && !remoteBehindNAT)
	if updateAddresses && !acceptUpdate {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeUnacceptableAddresses})
	} else if natDetection {
		payloads = append(payloads, buildPathNATDetectionPayloads(sa.channel.initiatorSPI, sa.channel.responderSPI, path)...)
	}
	if cookie2 != nil {
		payloads = append(payloads, &notifyPayload{notificationType: notificationTypeCookie2, data: cookie2.data})
	}
	return payloads, func() error {
		if childErr != nil {
			return childErr
		}
		if deleteIKE {
			return s.peerDeletedIKESA(sa, now)
		}
		if sa != s.ike {
			return nil
		}
		if s.originalInitiator {
			if replaceAdditional && s.mobike {
				s.additionalAddresses = additionalAddresses
				s.updateStatus()
			}
			if natDetection && s.mobike {
				s.observeNATMapping(sa, message.payloads, now)
			}
			return nil
		}
		if acceptUpdate {
			if s.rrc != nil && samePath(s.rrc.candidate, path) {
				s.rrc.credit = true
			}
			if !traits.datagram || traits.peer.Addr() == s.path.traits().peer.Addr() || natSupported && !remoteBehindNAT {
				s.switchPath(path)
			} else {
				s.requestReturnRoutability(path, now)
			}
			return nil
		}
		if !samePath(path, s.path) {
			s.peerPathSeen(path, now)
		}
		return nil
	}, nil
}

func appendUniqueAddress(addresses []netip.Addr, address netip.Addr) []netip.Addr {
	if slices.Contains(addresses, address) {
		return addresses
	}
	return append(addresses, address)
}

func (s *peerSession) peerDeletedIKESA(sa *ikeSA, now time.Duration) error {
	if sa != s.ike {
		if sa == s.stagedIKE {
			s.stagedIKE = nil
		}
		return s.retirePeerDeletedIKESA(sa, now)
	}
	staged := s.stagedIKE
	if staged == nil {
		return errPeerDeletedIKESA
	}
	s.stagedIKE = nil
	s.installIKESA(staged, now)
	return s.retirePeerDeletedIKESA(sa, now)
}

func (s *peerSession) peerPathSeen(path ikePath, now time.Duration) {
	if s.originalInitiator {
		return
	}
	if s.mobike {
		s.requestReturnRoutability(path, now)
		return
	}
	s.switchPath(path)
}

func (s *peerSession) switchPath(path ikePath) {
	if samePath(path, s.path) {
		return
	}
	if s.rrc != nil && samePath(s.rrc.candidate, path) {
		s.rrc.candidate = nil
	}
	s.setPath(path)
	if !s.originalInitiator {
		s.logger.DebugContext(s.ctx, "IKEv2 peer moved", describePeer(" to ", path.traits().peer))
	}
	s.notifyConfiguration(TunnelConfigurationEventMobility)
}

func (s *peerSession) applyDataPlaneSignals(now time.Duration) error {
	if ref := s.seenPath.Swap(nil); ref != nil && *ref != s.path.ref() {
		s.peerPathSeen(ref.path(), now)
	}
	if hint := int(s.pathMTUHint.Swap(0)); hint != 0 && hint < s.pathMTU {
		s.pathMTU = hint
		s.pathMTULowered = true
		s.updateDataPlane()
		s.logger.DebugContext(s.ctx, "lowered path MTU to ", hint)
		s.notifyConfiguration(TunnelConfigurationEventPathMTU)
	}
	return nil
}

type rrcExchange struct {
	candidate     ikePath
	cookie        []byte
	credit        bool
	awaiting      bool
	probedCurrent bool
	switches      int
}

func (s *peerSession) requestReturnRoutability(path ikePath, now time.Duration) {
	if s.originalInitiator || !s.mobike || samePath(path, s.path) || !path.traits().datagram {
		return
	}
	rrc := s.rrc
	if rrc == nil {
		s.rrc = &rrcExchange{candidate: path, credit: true}
		s.enqueue(s.rrc)
		return
	}
	inflight := s.ike.inflight == rrc
	switch {
	case rrc.candidate != nil && samePath(rrc.candidate, path):
		rrc.credit = true
	case !inflight:
		rrc.candidate = path
		rrc.credit = true
		return
	case rrc.switches < maxRRCPathSwitches:
		rrc.candidate = path
		rrc.credit = true
		rrc.switches++
		rrc.awaiting = true
	default:
		return
	}
	if inflight && rrc.awaiting {
		rrc.awaiting = false
		rrc.credit = false
		err := s.ike.channel.writeRequest(rrc.candidate)
		if err != nil {
			s.logger.DebugContext(s.ctx, "write IKE request to candidate path: ", err)
		}
	}
}

func (e *rrcExchange) priority() exchangePriority {
	return exchangePriorityMobility
}

func (e *rrcExchange) target() *ikeSA {
	return nil
}

func (e *rrcExchange) request(s *peerSession, sa *ikeSA, now time.Duration) (exchangeType, []payloadBody, error) {
	if e.candidate == nil || samePath(e.candidate, s.path) {
		s.rrc = nil
		return 0, nil, nil
	}
	e.cookie = make([]byte, mobikeCookie2Length)
	rand.Read(e.cookie)
	return exchangeTypeInformational, []payloadBody{&notifyPayload{notificationType: notificationTypeCookie2, data: e.cookie}}, nil
}

func (e *rrcExchange) requestPath(s *peerSession, sa *ikeSA) ikePath {
	return e.candidate
}

func (e *rrcExchange) sent(s *peerSession, sa *ikeSA) {
	e.credit = false
}

func (e *rrcExchange) retransmit(s *peerSession, sa *ikeSA, now time.Duration) error {
	if !e.probedCurrent {
		e.probedCurrent = true
		sa.channel.resendRequest(s.clock.at(now))
	} else {
		err := sa.channel.retransmit(s.clock.at(now))
		if err != nil {
			return err
		}
	}
	if e.candidate == nil {
		return nil
	}
	if e.credit {
		e.credit = false
		err := sa.channel.writeRequest(e.candidate)
		if err != nil {
			s.logger.DebugContext(s.ctx, "write IKE request to candidate path: ", err)
		}
	} else {
		e.awaiting = true
	}
	return nil
}

func (e *rrcExchange) response(s *peerSession, sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error {
	s.rrc = nil
	cookie2 := findNotification(inbound.message.payloads, notificationTypeCookie2)
	if e.candidate == nil || cookie2 == nil || !bytes.Equal(cookie2.data, e.cookie) || !samePath(inbound.path, e.candidate) {
		return nil
	}
	s.switchPath(e.candidate)
	return nil
}

func (e *rrcExchange) failed(s *peerSession, sa *ikeSA, err error) error {
	s.rrc = nil
	if err == errIKESARemoved {
		return nil
	}
	return err
}

type mobilityExchange struct {
	path               ikePath
	cookie             []byte
	reusedDPDMessageID bool
}

func (s *peerSession) requestPath() ikePath {
	if s.candidate != nil {
		return s.candidate
	}
	return s.path
}

func (s *peerSession) startMobilityUpdate(reusedDPDMessageID bool) {
	if s.mobility != nil {
		if reusedDPDMessageID && s.ike.inflight != s.mobility {
			s.mobility.reusedDPDMessageID = true
		}
		return
	}
	s.mobility = &mobilityExchange{reusedDPDMessageID: reusedDPDMessageID}
	s.enqueue(s.mobility)
}

func (s *peerSession) handleMigrate(candidate ikePath) {
	if s.candidate != nil {
		releasePath(s.candidate)
	}
	retainPath(candidate)
	s.candidate = candidate
	var reusedDPD bool
	if s.dpd != nil {
		if !s.dequeue(s.dpd) && s.ike.inflight == s.dpd {
			s.ike.inflight = nil
			s.ike.channel.cancelPending()
			reusedDPD = true
		}
		s.dpd = nil
	}
	now := s.clock.at(s.clock.now())
	for _, sa := range s.ikeSAs {
		err := sa.channel.rebindPath(candidate)
		if err != nil {
			s.logger.DebugContext(s.ctx, "rebind IKE path: ", err)
		}
		if sa.inflight != nil {
			sa.channel.resendRequest(now)
		}
	}
	s.startMobilityUpdate(reusedDPD)
}

func (s *peerSession) abandonCandidate(cause error) {
	candidate := s.candidate
	s.candidate = nil
	if s.mobility != nil && s.dequeue(s.mobility) {
		s.mobility = nil
	}
	for _, sa := range s.ikeSAs {
		err := sa.channel.rebindPath(s.path)
		if err != nil {
			s.logger.DebugContext(s.ctx, "rebind IKE path: ", err)
		}
	}
	releasePath(candidate)
	s.hooks.migrationFinished(candidate, cause)
}

func (e *mobilityExchange) priority() exchangePriority {
	return exchangePriorityMobility
}

func (e *mobilityExchange) target() *ikeSA {
	return nil
}

func (e *mobilityExchange) request(s *peerSession, sa *ikeSA, now time.Duration) (exchangeType, []payloadBody, error) {
	e.path = s.requestPath()
	e.cookie = make([]byte, mobikeCookie2Length)
	rand.Read(e.cookie)
	payloads := []payloadBody{
		&notifyPayload{notificationType: notificationTypeUpdateSAAddresses},
		&notifyPayload{notificationType: notificationTypeCookie2, data: e.cookie},
	}
	payloads = append(payloads, buildPathNATDetectionPayloads(sa.channel.initiatorSPI, sa.channel.responderSPI, e.path)...)
	return exchangeTypeInformational, payloads, nil
}

func (e *mobilityExchange) response(s *peerSession, sa *ikeSA, inbound ikeChannelInbound, now time.Duration) error {
	s.mobility = nil
	if !samePath(e.path, s.requestPath()) {
		if s.candidate != nil {
			s.startMobilityUpdate(false)
		}
		return nil
	}
	payloads := inbound.message.payloads
	cookie2 := findNotification(payloads, notificationTypeCookie2)
	if e.reusedDPDMessageID && errorNotification(payloads) == nil && cookie2 == nil {
		s.startMobilityUpdate(false)
		return nil
	}
	if errorNotification(payloads) != nil || cookie2 == nil || !bytes.Equal(cookie2.data, e.cookie) {
		if s.candidate != nil {
			s.abandonCandidate(errMigrationRefused)
			return nil
		}
		return errMigrationRefused
	}
	if s.candidate != nil {
		candidate := s.candidate
		s.candidate = nil
		s.switchPath(candidate)
		releasePath(candidate)
		sa.natHash = nil
		s.observeNATMapping(sa, payloads, now)
		s.hooks.migrationFinished(candidate, nil)
		return nil
	}
	s.observeNATMapping(sa, payloads, now)
	return nil
}

func (e *mobilityExchange) failed(s *peerSession, sa *ikeSA, err error) error {
	s.mobility = nil
	if err == errIKESARemoved {
		if s.candidate != nil {
			s.startMobilityUpdate(false)
		}
		return nil
	}
	return err
}
