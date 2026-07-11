package ikev2

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"net/netip"
)

func natDetectionHash(initiatorSPI uint64, responderSPI uint64, endpoint netip.AddrPort) []byte {
	address := endpoint.Addr().Unmap()
	if !address.IsValid() {
		address = netip.IPv4Unspecified()
	}
	hashInput := make([]byte, 0, 16+16+2)
	hashInput = binary.BigEndian.AppendUint64(hashInput, initiatorSPI)
	hashInput = binary.BigEndian.AppendUint64(hashInput, responderSPI)
	hashInput = append(hashInput, address.AsSlice()...)
	hashInput = binary.BigEndian.AppendUint16(hashInput, endpoint.Port())
	hashValue := sha1.Sum(hashInput)
	return hashValue[:]
}

func buildNATDetectionPayloads(initiatorSPI uint64, responderSPI uint64, local netip.AddrPort, peer netip.AddrPort) []payloadBody {
	if (!local.Addr().IsValid() || local.Addr().IsUnspecified()) && peer.Addr().Is6() {
		local = netip.AddrPortFrom(netip.IPv6Unspecified(), local.Port())
	}
	return []payloadBody{
		&notifyPayload{notificationType: notificationTypeNATDetectionSourceIP, data: natDetectionHash(initiatorSPI, responderSPI, local)},
		&notifyPayload{notificationType: notificationTypeNATDetectionDestinationIP, data: natDetectionHash(initiatorSPI, responderSPI, peer)},
	}
}

func detectNAT(initiatorSPI uint64, responderSPI uint64, payloads []payloadBody, local netip.AddrPort, peer netip.AddrPort) (supported bool, localBehindNAT bool, remoteBehindNAT bool) {
	var hasSource, hasDestination bool
	var sourceMatched, destinationMatched bool
	validLocal := local.Addr().IsValid() && !local.Addr().IsUnspecified() && local.Port() != 0
	validPeer := peer.Addr().IsValid() && !peer.Addr().IsUnspecified() && peer.Port() != 0
	var expectedLocal, expectedPeer []byte
	if validLocal {
		expectedLocal = natDetectionHash(initiatorSPI, responderSPI, local)
	}
	if validPeer {
		expectedPeer = natDetectionHash(initiatorSPI, responderSPI, peer)
	}
	for _, payload := range payloads {
		notification, loaded := payload.(*notifyPayload)
		if !loaded {
			continue
		}
		switch notification.notificationType {
		case notificationTypeNATDetectionSourceIP:
			hasSource = true
			if validPeer && bytes.Equal(notification.data, expectedPeer) {
				sourceMatched = true
			}
		case notificationTypeNATDetectionDestinationIP:
			hasDestination = true
			if validLocal && bytes.Equal(notification.data, expectedLocal) {
				destinationMatched = true
			}
		}
	}
	if !hasSource || !hasDestination {
		return false, false, false
	}
	return true, !destinationMatched, !sourceMatched
}
