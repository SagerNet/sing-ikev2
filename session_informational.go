package ikev2

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	mobikeCookie2Length = 16
	maxRRCPathSwitches  = 4
)

func (s *ikeSession) handleInformationalRequest(sa *ikeSA, message *ikeProtectedMessage, path ikePath) error {
	operation := s.operation
	now := time.Now()
	peerClosed := false
	var deletedSPIs [][]byte
	var updateAddresses, natDetection, noNATsAllowed bool
	var cookie2 *notifyPayload
	var replaceAdditionalAddresses bool
	var additionalAddresses []netip.Addr
	for _, payload := range message.payloads {
		switch body := payload.(type) {
		case *deletePayload:
			if body.protocolID == protocolIDIKE {
				if sa != s.ike {
					sa.retireAt = now.Add(ikeSADeleteGrace)
					if operation != nil && operation.peerIKE == sa {
						operation.peerDeleted = true
					}
				} else if operation != nil && operation.kind == localOperationIKERekey && operation.stage == localOperationRequest && operation.peerIKE != nil {
					operation.oldDeleted = true
				} else {
					peerClosed = true
				}
				continue
			}
			if body.protocolID != protocolIDESP || sa != s.ike {
				continue
			}
			for _, encodedSPI := range body.spis {
				spi := binary.BigEndian.Uint32(encodedSPI)
				if spi == s.child.esp.outboundSPI {
					if operation != nil && operation.kind == localOperationChildRekey && operation.stage == localOperationRequest && operation.peerChild != nil && !operation.adopted {
						operation.oldDeleted = true
					} else {
						peerClosed = true
					}
					deletedSPIs = append(deletedSPIs, binary.BigEndian.AppendUint32(nil, s.child.esp.inboundSPI))
					continue
				}
				child := common.Find(s.retiredChildren, func(candidate *childSA) bool {
					return candidate.esp.outboundSPI == spi
				})
				if child == nil {
					continue
				}
				child.retireAt = now.Add(childSADeleteOverlap)
				if child == s.previousOutbound {
					s.previousOutbound = nil
					s.publish()
				}
				if operation != nil && operation.peerChild == child {
					operation.peerDeleted = true
				}
				deletedSPIs = append(deletedSPIs, binary.BigEndian.AppendUint32(nil, child.esp.inboundSPI))
			}
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeUpdateSAAddresses:
				updateAddresses = true
			case notificationTypeNATDetectionSourceIP, notificationTypeNATDetectionDestinationIP:
				natDetection = true
			case notificationTypeCookie2:
				cookie2 = body
			case notificationTypeNoNATsAllowed:
				noNATsAllowed = true
			case notificationTypeAdditionalIPv4Address:
				address := netip.AddrFrom4([4]byte(body.data))
				replaceAdditionalAddresses = true
				if !slices.Contains(additionalAddresses, address) {
					additionalAddresses = append(additionalAddresses, address)
				}
			case notificationTypeAdditionalIPv6Address:
				address := netip.AddrFrom16([16]byte(body.data)).Unmap()
				replaceAdditionalAddresses = true
				if !slices.Contains(additionalAddresses, address) {
					additionalAddresses = append(additionalAddresses, address)
				}
			case notificationTypeNoAdditionalAddresses:
				replaceAdditionalAddresses = true
				additionalAddresses = nil
			}
		}
	}
	if s.client != nil && s.mobike && sa == s.ike {
		if replaceAdditionalAddresses {
			s.peerAdditionalAddresses = additionalAddresses
		}
		if natDetection {
			s.observeNATMapping(sa, message.payloads, s.path)
		}
	}
	var responsePayloads []payloadBody
	if len(deletedSPIs) != 0 {
		responsePayloads = append(responsePayloads, &deletePayload{protocolID: protocolIDESP, spis: deletedSPIs})
	}
	var natSupported, localBehindNAT, remoteBehindNAT bool
	if natDetection || updateAddresses {
		local := path.localAddress()
		natSupported, localBehindNAT, remoteBehindNAT = detectNAT(sa.initiatorSPI, sa.responderSPI, message.payloads, local, path.peerAddress())
		if s.server != nil && (!local.Addr().IsValid() || local.Addr().IsUnspecified()) {
			localBehindNAT = false
		}
	}
	acceptUpdate := updateAddresses && s.mobike && s.server != nil
	if acceptUpdate && noNATsAllowed && (!natSupported || localBehindNAT || remoteBehindNAT) {
		acceptUpdate = false
	}
	if updateAddresses && !acceptUpdate {
		responsePayloads = append(responsePayloads, &notifyPayload{notificationType: notificationTypeUnacceptableAddresses})
	} else if natDetection {
		responsePayloads = append(responsePayloads, buildNATDetectionPayloads(sa.initiatorSPI, sa.responderSPI, path.localAddress(), path.peerAddress())...)
	}
	if cookie2 != nil {
		responsePayloads = append(responsePayloads, &notifyPayload{notificationType: notificationTypeCookie2, data: cookie2.data})
	}
	_, err := s.sendResponse(sa, message.header, responsePayloads, path)
	if err != nil {
		return err
	}
	if peerClosed {
		return errPeerClosed
	}
	if s.server != nil {
		if !s.mobike {
			s.followPeerPath(path, false)
		} else if acceptUpdate {
			samePeerIP := s.path != nil && path.peerAddress().Addr() == s.path.peerAddress().Addr()
			_, isTCP := path.(*tcpPath)
			if isTCP || samePeerIP || (natSupported && !remoteBehindNAT) {
				if s.pendingRRCPath != nil && samePath(s.pendingRRCPath, path) {
					s.pendingRRCPath = nil
				}
				s.followPeerPath(path, true)
			} else {
				err = s.requestReturnRoutabilityCheck(path)
				if err != nil {
					return err
				}
			}
		} else if !updateAddresses && !samePath(s.path, path) {
			err = s.requestReturnRoutabilityCheck(path)
			if err != nil {
				return err
			}
		}
	}
	if operation != nil && operation.oldDeleted && operation.stage == localOperationRequest {
		return s.adoptDeletedRekeyCollision(operation)
	}
	return nil
}

func (s *ikeSession) requestReturnRoutabilityCheck(path ikePath) error {
	if s.server == nil || !s.mobike || path == nil || samePath(s.path, path) {
		return nil
	}
	if _, isTCP := path.(*tcpPath); isTCP {
		return nil
	}
	if s.operation != nil {
		if (s.operation.kind == localOperationRRC || s.operation.kind == localOperationDPD && s.operation.cookie2 != nil) &&
			s.operation.path != nil && samePath(s.operation.path, path) {
			s.pendingRRCPath = nil
			if s.operation.rrcAwaitingInbound && s.operation.owner.pending != nil {
				s.operation.rrcAwaitingInbound = false
				s.operation.rrcHasFreshInbound = false
				s.writeIKE(path, s.operation.owner.pending.packets)
			} else {
				s.operation.rrcHasFreshInbound = true
			}
			return nil
		}
		s.pendingRRCPath = path
		return nil
	}
	return s.startReturnRoutabilityCheck(path)
}

func (s *ikeSession) startReturnRoutabilityCheck(path ikePath) error {
	s.pendingRRCPath = nil
	cookie2 := make([]byte, mobikeCookie2Length)
	rand.Read(cookie2)
	operation := &localOperation{
		kind:    localOperationRRC,
		owner:   s.ike,
		path:    path,
		cookie2: cookie2,
	}
	payloads := []payloadBody{
		&notifyPayload{notificationType: notificationTypeCookie2, data: cookie2},
	}
	s.operation = operation
	_, err := s.sendRequest(s.ike, exchangeTypeInformational, payloads)
	if err != nil {
		s.operation = nil
		return err
	}
	return nil
}

func (s *ikeSession) completeReturnRoutabilityCheck(operation *localOperation, message *ikeProtectedMessage, path ikePath) error {
	s.operation = nil
	cookie2 := findNotification(message.payloads, notificationTypeCookie2)
	if cookie2 != nil && bytes.Equal(cookie2.data, operation.cookie2) && samePath(path, operation.path) {
		s.pendingRRCPath = nil
		s.followPeerPath(operation.path, true)
		return nil
	}
	if s.pendingRRCPath != nil && !samePath(s.path, s.pendingRRCPath) {
		return s.startReturnRoutabilityCheck(s.pendingRRCPath)
	}
	return nil
}

func (s *ikeSession) adoptDeletedRekeyCollision(operation *localOperation) error {
	if operation.kind == localOperationIKERekey {
		return s.adoptPeerRekey(operation)
	}
	if operation.adopted {
		return nil
	}
	s.previousOutbound = nil
	s.installChild(operation.peerChild)
	s.retireChildAfterDelete(operation.oldChild)
	operation.adopted = true
	return s.applyTunnelConfiguration(uint32(s.mtu), s.path)
}

func (s *ikeSession) handleNetworkChanged() error {
	if !s.mobike {
		return errNetworkChanged
	}
	if s.dialing || s.candidatePath != nil {
		s.networkChangePending = true
		return nil
	}
	s.dialing = true
	currentPeer := s.path.peerAddress().Addr()
	additionalAddresses := slices.Clone(s.peerAdditionalAddresses)
	s.dialWait.Go(func() {
		candidates := s.client.buildMOBIKECandidates(s.ctx, currentPeer, additionalAddresses)
		s.client.dialCandidatePaths(s, candidates)
	})
	return nil
}

func (s *ikeSession) advanceMOBIKECandidate() error {
	if s.candidatePath != nil {
		s.candidatePath.close()
		s.candidatePath = nil
	}
	if s.networkChangePending {
		s.networkChangePending = false
		s.remainingCandidates = nil
		if s.operation != nil {
			s.awaitingCandidateDial = true
		}
		return s.handleNetworkChanged()
	}
	candidates := s.remainingCandidates
	s.remainingCandidates = nil
	if len(candidates) == 0 {
		return errNetworkChanged
	}
	if s.operation != nil {
		s.awaitingCandidateDial = true
	}
	s.dialing = true
	s.dialWait.Go(func() {
		s.client.dialCandidatePaths(s, candidates)
	})
	return nil
}

func (s *ikeSession) handlePathDialed(path ikePath, remainingCandidates []M.Socksaddr, err error) error {
	s.dialing = false
	s.awaitingCandidateDial = false
	if err != nil {
		return E.Cause1(errNetworkChanged, err)
	}
	if s.networkChangePending {
		s.networkChangePending = false
		path.close()
		if s.operation != nil {
			s.awaitingCandidateDial = true
		}
		return s.handleNetworkChanged()
	}
	if s.candidatePath != nil {
		s.candidatePath.close()
	}
	s.candidatePath = path
	s.remainingCandidates = remainingCandidates
	if s.operation != nil && s.operation.owner.pending != nil {
		s.operation.owner.pending.attempt = 0
		s.operation.owner.pending.retransmitAt = time.Now().Add(s.runtime.retransmissionDelays[0])
		s.writeIKE(path, s.operation.owner.pending.packets)
	}
	return nil
}

func (s *ikeSession) handlePathFailed(path ikePath, err error) error {
	if path == s.candidatePath {
		if len(s.remainingCandidates) > 0 || s.networkChangePending {
			return s.advanceMOBIKECandidate()
		}
		s.candidatePath.close()
		s.candidatePath = nil
		return E.Cause1(errNetworkChanged, err)
	}
	if path != s.path {
		return nil
	}
	if !s.mobike {
		return E.Cause(err, "read IKEv2 path")
	}
	if s.server != nil {
		return nil
	}
	return s.handleNetworkChanged()
}

func (s *ikeSession) startMOBIKEUpdate() error {
	s.natMappingChanged = false
	requestPath := s.requestPath()
	operation := &localOperation{kind: localOperationMOBIKE, owner: s.ike, path: requestPath, cookie2: make([]byte, mobikeCookie2Length)}
	rand.Read(operation.cookie2)
	payloads := []payloadBody{
		&notifyPayload{notificationType: notificationTypeUpdateSAAddresses},
		&notifyPayload{notificationType: notificationTypeCookie2, data: operation.cookie2},
	}
	payloads = append(payloads, buildNATDetectionPayloads(s.ike.initiatorSPI, s.ike.responderSPI, requestPath.localAddress(), requestPath.peerAddress())...)
	s.operation = operation
	_, err := s.sendRequest(s.ike, exchangeTypeInformational, payloads)
	return err
}

func (s *ikeSession) completeMOBIKEUpdate(operation *localOperation, message *ikeProtectedMessage) error {
	s.operation = nil
	s.awaitingCandidateDial = false
	if s.candidatePath != nil && s.candidatePath != operation.path {
		if s.networkChangePending {
			return s.advanceMOBIKECandidate()
		}
		return s.startMOBIKEUpdate()
	}
	if s.candidatePath == nil && operation.path != s.path {
		if s.networkChangePending && !s.dialing {
			s.networkChangePending = false
			return s.handleNetworkChanged()
		}
		return nil
	}
	notification := errorNotification(message.payloads)
	if notification != nil {
		if len(s.remainingCandidates) > 0 || s.networkChangePending {
			return s.advanceMOBIKECandidate()
		}
		return E.Extend(errNetworkChanged, "peer refused the MOBIKE address update with notification ", uint16(notification.notificationType))
	}
	cookie2 := findNotification(message.payloads, notificationTypeCookie2)
	if cookie2 == nil || !bytes.Equal(cookie2.data, operation.cookie2) {
		if len(s.remainingCandidates) > 0 || s.networkChangePending {
			return s.advanceMOBIKECandidate()
		}
		return E.Extend(errNetworkChanged, "MOBIKE address update response did not echo COOKIE2")
	}
	targetPath := s.path
	switchingPath := s.candidatePath != nil && s.candidatePath == operation.path
	if switchingPath {
		targetPath = s.candidatePath
	}
	if s.peerNoNATsAllowed {
		_, localBehindNAT, remoteBehindNAT := detectNAT(operation.owner.initiatorSPI, operation.owner.responderSPI, message.payloads, targetPath.localAddress(), targetPath.peerAddress())
		if localBehindNAT || remoteBehindNAT {
			if len(s.remainingCandidates) > 0 || s.networkChangePending {
				return s.advanceMOBIKECandidate()
			}
			return E.Extend(errNetworkChanged, "peer disallowed NAT on the migrated MOBIKE path")
		}
	}
	s.remainingCandidates = nil
	nextMTU := s.mtuForPath(targetPath)
	if s.client != nil {
		s.client.raiseOuterHeadroom(targetPath.outerFrontHeadroom(), targetPath.outerRearHeadroom())
	}
	err := s.applyTunnelConfiguration(uint32(nextMTU), targetPath)
	if err != nil {
		return err
	}
	if switchingPath {
		oldPath := s.path
		s.outboundAccess.Lock()
		s.path = targetPath
		s.candidatePath = nil
		s.mtu = nextMTU
		s.publish()
		s.outboundAccess.Unlock()
		oldPath.close()
		s.natMappingHash = nil
	}
	s.observeNATMapping(operation.owner, message.payloads, s.path)
	if s.networkChangePending {
		s.networkChangePending = false
		return s.handleNetworkChanged()
	}
	return nil
}
