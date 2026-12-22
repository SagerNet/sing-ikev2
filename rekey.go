package ikev2

import (
	"bytes"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

type rekeyExchangeKind uint8

const (
	rekeyExchangeKindChild rekeyExchangeKind = iota + 1
	rekeyExchangeKindIKE
)

type createChildSARekeyExchange struct {
	kind                  rekeyExchangeKind
	securityAssociation   *securityAssociationPayload
	keyExchange           *keyExchangePayload
	nonce                 *noncePayload
	rekeyNotification     *notifyPayload
	additionalKeyExchange *notifyPayload
	initiatorSelectors    *trafficSelectorPayload
	responderSelectors    *trafficSelectorPayload
}

func extractCreateChildSARekeyExchange(payloads []payloadBody) (*createChildSARekeyExchange, error) {
	exchange := &createChildSARekeyExchange{}
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *securityAssociationPayload:
			exchange.securityAssociation = body
		case *keyExchangePayload:
			exchange.keyExchange = body
		case *noncePayload:
			exchange.nonce = body
		case *trafficSelectorPayload:
			if body.kind == payloadTypeTrafficSelectorInitiator {
				exchange.initiatorSelectors = body
			} else {
				exchange.responderSelectors = body
			}
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeAdditionalKeyExchange:
				exchange.additionalKeyExchange = body
			case notificationTypeRekeySA:
				exchange.rekeyNotification = body
			}
		}
	}
	if exchange.securityAssociation == nil || exchange.nonce == nil {
		return nil, E.New("CREATE_CHILD_SA exchange is missing SA or nonce")
	}
	if !slices.ContainsFunc(exchange.securityAssociation.proposals, func(candidate proposal) bool {
		return candidate.protocolID != protocolIDIKE
	}) {
		exchange.kind = rekeyExchangeKindIKE
		return exchange, nil
	}
	if exchange.initiatorSelectors == nil || exchange.responderSelectors == nil {
		return nil, E.New("Child SA exchange is missing TSi or TSr")
	}
	if exchange.rekeyNotification != nil && len(exchange.rekeyNotification.spi) != 4 {
		return nil, E.New("REKEY_SA notification has an invalid SPI")
	}
	exchange.kind = rekeyExchangeKindChild
	return exchange, nil
}

func lowerRekeyNonce(left []byte, right []byte) []byte {
	if bytes.Compare(left, right) <= 0 {
		return left
	}
	return right
}
