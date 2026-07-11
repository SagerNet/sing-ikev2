package ikev2

import (
	"bytes"
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

type trafficSelectorPayload struct {
	kind      payloadType
	selectors []trafficSelector
}

type trafficSelector struct {
	selectorType trafficSelectorType
	ipProtocolID uint8
	startPort    uint16
	endPort      uint16
	startAddress []byte
	endAddress   []byte
}

func (payload *trafficSelectorPayload) payloadType() payloadType {
	return payload.kind
}

func (payload *trafficSelectorPayload) marshalPayloadBody() []byte {
	encodedPayload := []byte{byte(len(payload.selectors)), 0, 0, 0}
	for _, selector := range payload.selectors {
		encodedPayload = append(encodedPayload, byte(selector.selectorType), selector.ipProtocolID)
		encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(8+len(selector.startAddress)+len(selector.endAddress)))
		encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, selector.startPort)
		encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, selector.endPort)
		encodedPayload = append(encodedPayload, selector.startAddress...)
		encodedPayload = append(encodedPayload, selector.endAddress...)
	}
	return encodedPayload
}

func parseTrafficSelectorPayload(kind payloadType, data []byte) (*trafficSelectorPayload, error) {
	if len(data) < 4 {
		return nil, E.New("truncated traffic selector payload")
	}
	declaredCount := int(data[0])
	if declaredCount == 0 {
		return nil, E.New("traffic selector count is zero")
	}
	selectors := make([]trafficSelector, 0, declaredCount)
	remainingSelectors := data[4:]
	for len(remainingSelectors) != 0 {
		if len(remainingSelectors) < 8 {
			return nil, E.New("truncated individual traffic selector")
		}
		selectorLength := int(binary.BigEndian.Uint16(remainingSelectors[2:4]))
		if selectorLength < 8 {
			return nil, E.New("invalid traffic selector length: ", selectorLength)
		}
		if selectorLength > len(remainingSelectors) {
			return nil, E.New("truncated traffic selector: declared ", selectorLength, ", remaining ", len(remainingSelectors))
		}
		selectorTypeValue := trafficSelectorType(remainingSelectors[0])
		addressLength, lengthError := trafficSelectorAddressLength(selectorTypeValue)
		if lengthError != nil {
			return nil, lengthError
		}
		expectedLength := 8 + 2*addressLength
		if selectorLength != expectedLength {
			return nil, E.New("invalid traffic selector length ", selectorLength, " for type ", uint8(selectorTypeValue))
		}
		selectorValue := trafficSelector{
			selectorType: selectorTypeValue,
			ipProtocolID: remainingSelectors[1],
			startPort:    binary.BigEndian.Uint16(remainingSelectors[4:6]),
			endPort:      binary.BigEndian.Uint16(remainingSelectors[6:8]),
			startAddress: append([]byte(nil), remainingSelectors[8:8+addressLength]...),
			endAddress:   append([]byte(nil), remainingSelectors[8+addressLength:expectedLength]...),
		}
		validationError := validateTrafficSelector(selectorValue)
		if validationError != nil {
			return nil, validationError
		}
		selectors = append(selectors, selectorValue)
		if len(selectors) > declaredCount {
			return nil, E.New("more traffic selectors than declared: ", declaredCount)
		}
		remainingSelectors = remainingSelectors[selectorLength:]
	}
	if len(selectors) != declaredCount {
		return nil, E.New("traffic selector count mismatch: declared ", declaredCount, ", parsed ", len(selectors))
	}
	return &trafficSelectorPayload{kind: kind, selectors: selectors}, nil
}

func validateTrafficSelector(selector trafficSelector) error {
	addressLength, lengthError := trafficSelectorAddressLength(selector.selectorType)
	if lengthError != nil {
		return lengthError
	}
	if len(selector.startAddress) != addressLength || len(selector.endAddress) != addressLength {
		return E.New("invalid traffic selector address length")
	}
	if selector.startPort > selector.endPort && !(selector.startPort == ^uint16(0) && selector.endPort == 0) {
		return E.New("invalid traffic selector port range: ", selector.startPort, "-", selector.endPort)
	}
	if selector.ipProtocolID == 0 && (selector.startPort != 0 || selector.endPort != ^uint16(0)) {
		return E.New("wildcard IP protocol does not cover the full port range")
	}
	if bytes.Compare(selector.startAddress, selector.endAddress) > 0 {
		return E.New("traffic selector start address exceeds end address")
	}
	return nil
}

func trafficSelectorAddressLength(selectorTypeValue trafficSelectorType) (int, error) {
	switch selectorTypeValue {
	case trafficSelectorTypeIPv4Range:
		return 4, nil
	case trafficSelectorTypeIPv6Range:
		return 16, nil
	default:
		return 0, E.New("unsupported traffic selector type: ", uint8(selectorTypeValue))
	}
}
