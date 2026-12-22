package ikev2

import (
	"encoding/binary"
	"net/netip"
	"slices"

	"github.com/sagernet/sing/common"
)

const ikePSKKeyPad = "Key Pad for IKEv2"

type ikeHandshake struct {
	initRequest         []byte
	initResponse        []byte
	initiatorNonce      []byte
	responderNonce      []byte
	peerSignatureHashes []signatureHashAlgorithm
	intermediate        ikeIntermediateAuthenticator
	intermediateOctets  []byte
}

func (h *ikeHandshake) signedOctets(keys *ikeKeyMaterial, authenticatingInitiator bool, identificationBody []byte) []byte {
	message, nonce, skP := h.initResponse, h.initiatorNonce, keys.skPR
	if authenticatingInitiator {
		message, nonce, skP = h.initRequest, h.responderNonce, keys.skPI
	}
	macedIdentification := cryptoPRF(keys.suite.pseudorandom, skP, identificationBody)
	return slices.Concat(message, nonce, macedIdentification, h.intermediateOctets)
}

func computePSKAuthentication(pseudorandom transformID, psk []byte, signedOctets []byte) []byte {
	return cryptoPRF(pseudorandom, cryptoPRF(pseudorandom, psk, []byte(ikePSKKeyPad)), signedOctets)
}

type ikeIntermediateAuthenticator struct {
	initiatorDigest []byte
	responderDigest []byte
	used            bool
}

func intermediateAuthenticationChunk(header ikeHeader, firstPayload payloadType, payloadData []byte) []byte {
	chunk := make([]byte, ikeEncryptedHeaderLength+len(payloadData))
	header.nextPayload = payloadTypeEncrypted
	header.length = uint32(len(chunk))
	putIKEHeader(chunk, header)
	chunk[ikeHeaderLength] = byte(firstPayload)
	binary.BigEndian.PutUint16(chunk[ikeHeaderLength+2:], uint16(4+len(payloadData)))
	copy(chunk[ikeEncryptedHeaderLength:], payloadData)
	return chunk
}

func (a *ikeIntermediateAuthenticator) accumulate(keys *ikeKeyMaterial, request *ikeProtectedMessage, response *ikeProtectedMessage) {
	requestChunk := intermediateAuthenticationChunk(request.header, request.firstPayload, request.payloadData)
	responseChunk := intermediateAuthenticationChunk(response.header, response.firstPayload, response.payloadData)
	a.initiatorDigest = cryptoPRF(keys.suite.pseudorandom, keys.skPI, slices.Concat(a.initiatorDigest, requestChunk))
	a.responderDigest = cryptoPRF(keys.suite.pseudorandom, keys.skPR, slices.Concat(a.responderDigest, responseChunk))
	a.used = true
}

func (a *ikeIntermediateAuthenticator) signedOctetsSuffix(authenticationMessageID uint32) []byte {
	if !a.used {
		return nil
	}
	return binary.BigEndian.AppendUint32(slices.Concat(a.initiatorDigest, a.responderDigest), authenticationMessageID)
}

func deriveIntermediateIKEKeyMaterial(previousKeys *ikeKeyMaterial, sharedSecret []byte, initiatorNonce []byte, responderNonce []byte, initiatorSPI uint64, responderSPI uint64) *ikeKeyMaterial {
	skeyseed := cryptoPRF(previousKeys.suite.pseudorandom, previousKeys.skD, slices.Concat(sharedSecret, initiatorNonce, responderNonce))
	return expandIKEKeyMaterial(previousKeys.suite, skeyseed, initiatorNonce, responderNonce, initiatorSPI, responderSPI)
}

type initPayloads struct {
	securityAssociation    *securityAssociationPayload
	keyExchange            *keyExchangePayload
	nonce                  *noncePayload
	cookie                 *notifyPayload
	invalidKeyExchange     *notifyPayload
	errorNotification      *notifyPayload
	natDetection           bool
	fragmentationSupported bool
	intermediateSupported  bool
	signatureHashes        []signatureHashAlgorithm
}

func extractInitPayloads(payloads []payloadBody) initPayloads {
	var result initPayloads
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *securityAssociationPayload:
			result.securityAssociation = body
		case *keyExchangePayload:
			result.keyExchange = body
		case *noncePayload:
			result.nonce = body
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeCookie:
				result.cookie = body
			case notificationTypeInvalidKEPayload:
				result.invalidKeyExchange = body
			case notificationTypeNATDetectionSourceIP, notificationTypeNATDetectionDestinationIP:
				result.natDetection = true
			case notificationTypeIKEv2FragmentationSupported:
				result.fragmentationSupported = true
			case notificationTypeIntermediateExchangeSupported:
				result.intermediateSupported = true
			case notificationTypeSignatureHashAlgorithms:
				result.signatureHashes = parseSignatureHashAlgorithms(body.data)
			default:
				if body.notificationType.isError() && result.errorNotification == nil {
					result.errorNotification = body
				}
			}
		}
	}
	return result
}

type authPayloads struct {
	initiatorIdentity         *identificationPayload
	responderIdentity         *identificationPayload
	authentication            *authenticationPayload
	extensibleAuthentication  *extensibleAuthenticationPayload
	certificates              []*certificatePayload
	configuration             *configurationPayload
	securityAssociation       *securityAssociationPayload
	initiatorSelectors        *trafficSelectorPayload
	responderSelectors        *trafficSelectorPayload
	errorNotification         *notifyPayload
	initialContact            bool
	mobikeSupported           bool
	additionalAddressesListed bool
	additionalAddresses       []netip.Addr
}

func extractAuthPayloads(payloads []payloadBody) authPayloads {
	var result authPayloads
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *identificationPayload:
			if body.kind == payloadTypeIdentificationInitiator {
				result.initiatorIdentity = body
			} else {
				result.responderIdentity = body
			}
		case *authenticationPayload:
			result.authentication = body
		case *extensibleAuthenticationPayload:
			result.extensibleAuthentication = body
		case *certificatePayload:
			result.certificates = append(result.certificates, body)
		case *configurationPayload:
			result.configuration = body
		case *securityAssociationPayload:
			result.securityAssociation = body
		case *trafficSelectorPayload:
			if body.kind == payloadTypeTrafficSelectorInitiator {
				result.initiatorSelectors = body
			} else {
				result.responderSelectors = body
			}
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeInitialContact:
				result.initialContact = true
			case notificationTypeMOBIKESupported:
				result.mobikeSupported = true
			case notificationTypeAdditionalIPv4Address, notificationTypeAdditionalIPv6Address:
				result.additionalAddressesListed = true
				result.additionalAddresses = appendAdditionalAddress(result.additionalAddresses, body.data)
			case notificationTypeNoAdditionalAddresses:
				result.additionalAddressesListed = true
				result.additionalAddresses = nil
			default:
				if body.notificationType.isError() && result.errorNotification == nil {
					result.errorNotification = body
				}
			}
		}
	}
	return result
}

func additionalAddressNotifications(addresses []netip.Addr) []payloadBody {
	return common.Map(addresses, func(address netip.Addr) payloadBody {
		address = address.Unmap()
		if address.Is4() {
			data := address.As4()
			return &notifyPayload{notificationType: notificationTypeAdditionalIPv4Address, data: data[:]}
		}
		data := address.As16()
		return &notifyPayload{notificationType: notificationTypeAdditionalIPv6Address, data: data[:]}
	})
}

func hostTrafficSelectors(addresses []netip.Prefix) []trafficSelector {
	return common.Map(addresses, func(address netip.Prefix) trafficSelector {
		return trafficSelectorForPrefix(netip.PrefixFrom(address.Addr(), address.Addr().BitLen()))
	})
}

func wildcardTrafficSelectors() []trafficSelector {
	return []trafficSelector{
		trafficSelectorForPrefix(netip.PrefixFrom(netip.IPv4Unspecified(), 0)),
		trafficSelectorForPrefix(netip.PrefixFrom(netip.IPv6Unspecified(), 0)),
	}
}
