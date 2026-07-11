package ikev2

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

type deletePayload struct {
	protocolID protocolID
	spis       [][]byte
}

func (*deletePayload) payloadType() payloadType {
	return payloadTypeDelete
}

func (payload *deletePayload) marshalPayloadBody() []byte {
	var spiSize int
	if len(payload.spis) != 0 {
		spiSize = len(payload.spis[0])
	}
	encodedPayload := []byte{byte(payload.protocolID), byte(spiSize)}
	encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(len(payload.spis)))
	for _, spi := range payload.spis {
		encodedPayload = append(encodedPayload, spi...)
	}
	return encodedPayload
}

func parseDeletePayload(data []byte) (*deletePayload, error) {
	if len(data) < 4 {
		return nil, E.New("truncated delete payload")
	}
	protocolValue := protocolID(data[0])
	spiSize := int(data[1])
	spiCount := int(binary.BigEndian.Uint16(data[2:4]))
	switch protocolValue {
	case protocolIDIKE:
		if spiSize != 0 || spiCount != 0 {
			return nil, E.New("IKE delete payload has non-zero SPI size or count")
		}
	case protocolIDAH, protocolIDESP:
		if spiSize != 4 || spiCount == 0 {
			return nil, E.New("AH/ESP delete payload has invalid SPI size or count")
		}
	default:
		return nil, E.New("invalid delete protocol ID: ", uint8(protocolValue))
	}
	expectedLength := 4 + spiSize*spiCount
	if expectedLength != len(data) {
		return nil, E.New("delete payload length mismatch: expected ", expectedLength, ", actual ", len(data))
	}
	spis := make([][]byte, spiCount)
	offset := 4
	for spiIndex := range spiCount {
		spis[spiIndex] = append([]byte(nil), data[offset:offset+spiSize]...)
		offset += spiSize
	}
	return &deletePayload{protocolID: protocolValue, spis: spis}, nil
}
