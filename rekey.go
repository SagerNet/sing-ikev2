package ikev2

import (
	"bytes"
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

var errAdditionalChildSAUnsupported = E.New("additional Child SAs are not supported")

type rekeyExchangeKind uint8

const (
	rekeyExchangeKindChild rekeyExchangeKind = iota + 1
	rekeyExchangeKindIKE
)

type createChildSARekeyExchange struct {
	kind                  rekeyExchangeKind
	response              bool
	securityAssociation   *securityAssociationPayload
	keyExchange           *keyExchangePayload
	nonce                 *noncePayload
	rekeyNotification     *notifyPayload
	additionalKeyExchange *notifyPayload
	initiatorSelectors    *trafficSelectorPayload
	responderSelectors    *trafficSelectorPayload
	configuration         *configurationPayload
}

func extractCreateChildSARekeyExchange(header ikeHeader, payloads []payloadBody) (*createChildSARekeyExchange, error) {
	exchange := &createChildSARekeyExchange{response: header.flags&ikeFlagResponse != 0}
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *securityAssociationPayload:
			if exchange.securityAssociation != nil {
				return nil, E.New("multiple SA payloads in CREATE_CHILD_SA exchange")
			}
			exchange.securityAssociation = body
		case *keyExchangePayload:
			if exchange.keyExchange != nil {
				return nil, E.New("multiple KE payloads in CREATE_CHILD_SA exchange")
			}
			exchange.keyExchange = body
		case *noncePayload:
			if exchange.nonce != nil {
				return nil, E.New("multiple nonce payloads in CREATE_CHILD_SA exchange")
			}
			exchange.nonce = body
		case *trafficSelectorPayload:
			if body.kind == payloadTypeTrafficSelectorInitiator {
				if exchange.initiatorSelectors != nil {
					return nil, E.New("multiple TSi payloads in CREATE_CHILD_SA exchange")
				}
				exchange.initiatorSelectors = body
			} else {
				if exchange.responderSelectors != nil {
					return nil, E.New("multiple TSr payloads in CREATE_CHILD_SA exchange")
				}
				exchange.responderSelectors = body
			}
		case *configurationPayload:
			if exchange.configuration != nil {
				return nil, E.New("multiple CP payloads in CREATE_CHILD_SA exchange")
			}
			exchange.configuration = body
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeAdditionalKeyExchange:
				if !exchange.response {
					return nil, E.New("CREATE_CHILD_SA request contains an ADDITIONAL_KEY_EXCHANGE notification")
				}
				if exchange.additionalKeyExchange != nil {
					return nil, E.New("multiple ADDITIONAL_KEY_EXCHANGE notifications in CREATE_CHILD_SA response")
				}
				if body.protocolID != protocolIDNone || len(body.spi) != 0 || len(body.data) == 0 {
					return nil, E.New("invalid ADDITIONAL_KEY_EXCHANGE notification in CREATE_CHILD_SA response")
				}
				exchange.additionalKeyExchange = body
			case notificationTypeRekeySA:
				if exchange.rekeyNotification != nil {
					return nil, E.New("multiple REKEY_SA notifications in CREATE_CHILD_SA exchange")
				}
				exchange.rekeyNotification = body
			}
		}
	}
	if exchange.securityAssociation == nil || exchange.nonce == nil {
		return nil, E.New("CREATE_CHILD_SA rekey exchange is missing SA or nonce")
	}
	protocol, err := classifyRekeyProposals(exchange.securityAssociation.proposals, exchange.response)
	if err != nil {
		return nil, err
	}
	if protocol == protocolIDIKE {
		exchange.kind = rekeyExchangeKindIKE
		if exchange.keyExchange == nil {
			return nil, E.New("IKE rekey exchange is missing KE payload")
		}
		if exchange.rekeyNotification != nil || exchange.initiatorSelectors != nil || exchange.responderSelectors != nil || exchange.configuration != nil {
			return nil, E.New("IKE rekey exchange contains Child SA payloads")
		}
		return exchange, nil
	}
	exchange.kind = rekeyExchangeKindChild
	if exchange.initiatorSelectors == nil || exchange.responderSelectors == nil {
		return nil, E.New("Child rekey exchange is missing TSi or TSr")
	}
	if exchange.response {
		if exchange.rekeyNotification != nil {
			return nil, E.New("Child rekey response contains REKEY_SA notification")
		}
		return exchange, nil
	}
	if exchange.rekeyNotification == nil {
		return nil, errAdditionalChildSAUnsupported
	}
	if exchange.rekeyNotification.protocolID != protocolIDESP ||
		len(exchange.rekeyNotification.spi) != 4 ||
		binary.BigEndian.Uint32(exchange.rekeyNotification.spi) == 0 ||
		len(exchange.rekeyNotification.data) != 0 {
		return nil, E.New("invalid Child rekey REKEY_SA notification")
	}
	return exchange, nil
}

func classifyRekeyProposals(proposals []proposal, response bool) (protocolID, error) {
	if response {
		if len(proposals) != 1 {
			return protocolIDNone, E.New("CREATE_CHILD_SA response must contain one proposal selection")
		}
	} else {
		numberingError := validateProposalNumbers(proposals, true)
		if numberingError != nil {
			return protocolIDNone, numberingError
		}
	}
	protocol := proposals[0].protocolID
	if protocol != protocolIDIKE && protocol != protocolIDESP {
		return protocolIDNone, E.New("CREATE_CHILD_SA proposal has unsupported protocol: ", uint8(protocol))
	}
	for _, candidate := range proposals {
		if candidate.protocolID != protocol {
			return protocolIDNone, E.New("CREATE_CHILD_SA SA payload mixes proposal protocols")
		}
		if protocol == protocolIDIKE && (len(candidate.spi) != 8 || binary.BigEndian.Uint64(candidate.spi) == 0) {
			return protocolIDNone, E.New("IKE rekey proposal has an invalid new SPI")
		}
		if protocol == protocolIDESP && (len(candidate.spi) != 4 || binary.BigEndian.Uint32(candidate.spi) == 0) {
			return protocolIDNone, E.New("Child rekey proposal has an invalid new SPI")
		}
	}
	return protocol, nil
}

func validateEquivalentRekeyTrafficSelectors(left *trafficSelectorPayload, right *trafficSelectorPayload) error {
	err := validateTrafficSelectorSelection(left, right)
	if err != nil {
		return err
	}
	return validateTrafficSelectorSelection(right, left)
}

func lowerRekeyNonce(left []byte, right []byte) []byte {
	if bytes.Compare(left, right) <= 0 {
		return left
	}
	return right
}
