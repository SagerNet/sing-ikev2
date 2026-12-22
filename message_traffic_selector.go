package ikev2

import (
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
	selectors := make([]trafficSelector, 0, 2)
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
		selectorData := remainingSelectors[:selectorLength]
		remainingSelectors = remainingSelectors[selectorLength:]
		selectorTypeValue := trafficSelectorType(selectorData[0])
		addressLength := trafficSelectorAddressLength(selectorTypeValue)
		if addressLength == 0 || selectorLength != 8+2*addressLength {
			continue
		}
		selectors = append(selectors, trafficSelector{
			selectorType: selectorTypeValue,
			ipProtocolID: selectorData[1],
			startPort:    binary.BigEndian.Uint16(selectorData[4:6]),
			endPort:      binary.BigEndian.Uint16(selectorData[6:8]),
			startAddress: append([]byte(nil), selectorData[8:8+addressLength]...),
			endAddress:   append([]byte(nil), selectorData[8+addressLength:]...),
		})
	}
	return &trafficSelectorPayload{kind: kind, selectors: selectors}, nil
}

func trafficSelectorAddressLength(selectorTypeValue trafficSelectorType) int {
	switch selectorTypeValue {
	case trafficSelectorTypeIPv4Range:
		return 4
	case trafficSelectorTypeIPv6Range:
		return 16
	default:
		return 0
	}
}
