package ikev2

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

type securityAssociationPayload struct {
	proposals []proposal
}

type proposal struct {
	number     uint8
	protocolID protocolID
	spi        []byte
	transforms []transform
}

type transform struct {
	transformType transformType
	id            transformID
	attributes    []transformAttribute
}

type transformAttribute struct {
	attributeType transformAttributeType
	typeValue     bool
	value         []byte
}

func (*securityAssociationPayload) payloadType() payloadType {
	return payloadTypeSecurityAssociation
}

func (payload *securityAssociationPayload) marshalPayloadBody() []byte {
	var encodedPayload []byte
	for proposalIndex, proposalValue := range payload.proposals {
		proposalStart := len(encodedPayload)
		var proposalMarker byte
		if proposalIndex+1 < len(payload.proposals) {
			proposalMarker = 2
		}
		encodedPayload = append(encodedPayload, proposalMarker, 0, 0, 0, proposalValue.number, byte(proposalValue.protocolID), byte(len(proposalValue.spi)), byte(len(proposalValue.transforms)))
		encodedPayload = append(encodedPayload, proposalValue.spi...)
		for transformIndex, transformValue := range proposalValue.transforms {
			transformStart := len(encodedPayload)
			var transformMarker byte
			if transformIndex+1 < len(proposalValue.transforms) {
				transformMarker = 3
			}
			encodedPayload = append(encodedPayload, transformMarker, 0, 0, 0, byte(transformValue.transformType), 0)
			encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(transformValue.id))
			for _, attribute := range transformValue.attributes {
				if attribute.typeValue {
					encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(attribute.attributeType)|0x8000)
				} else {
					encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(attribute.attributeType))
					encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(len(attribute.value)))
				}
				encodedPayload = append(encodedPayload, attribute.value...)
			}
			binary.BigEndian.PutUint16(encodedPayload[transformStart+2:], uint16(len(encodedPayload)-transformStart))
		}
		binary.BigEndian.PutUint16(encodedPayload[proposalStart+2:], uint16(len(encodedPayload)-proposalStart))
	}
	return encodedPayload
}

func parseSecurityAssociationPayload(data []byte) (*securityAssociationPayload, error) {
	if len(data) == 0 {
		return nil, E.New("security association has no proposals")
	}
	proposals := make([]proposal, 0, 1)
	remainingProposals := data
	for len(remainingProposals) != 0 {
		if len(remainingProposals) < 8 {
			return nil, E.New("truncated proposal header")
		}
		proposalLength := int(binary.BigEndian.Uint16(remainingProposals[2:4]))
		if proposalLength < 8 {
			return nil, E.New("invalid proposal length: ", proposalLength)
		}
		if proposalLength > len(remainingProposals) {
			return nil, E.New("truncated proposal: declared ", proposalLength, ", remaining ", len(remainingProposals))
		}
		lastMarker := remainingProposals[0]
		expectedLastMarker := byte(0)
		if proposalLength < len(remainingProposals) {
			expectedLastMarker = 2
		}
		if lastMarker != expectedLastMarker {
			return nil, E.New("invalid proposal last marker: ", lastMarker, ", expected ", expectedLastMarker)
		}
		spiSize := int(remainingProposals[6])
		if 8+spiSize > proposalLength {
			return nil, E.New("proposal SPI exceeds proposal length")
		}
		proposalValue := proposal{
			number:     remainingProposals[4],
			protocolID: protocolID(remainingProposals[5]),
			spi:        append([]byte(nil), remainingProposals[8:8+spiSize]...),
		}
		if proposalValue.number == 0 {
			return nil, E.New("proposal number is zero")
		}
		spiValidationError := validateProposalSPI(proposalValue.protocolID, proposalValue.spi)
		if spiValidationError != nil {
			return nil, spiValidationError
		}
		declaredTransformCount := int(remainingProposals[7])
		if declaredTransformCount == 0 {
			return nil, E.New("proposal has no transforms")
		}
		transformData := remainingProposals[8+spiSize : proposalLength]
		transforms, parseError := parseTransforms(transformData, declaredTransformCount)
		if parseError != nil {
			return nil, E.Cause(parseError, "parse proposal ", proposalValue.number)
		}
		proposalValue.transforms = transforms
		proposals = append(proposals, proposalValue)
		remainingProposals = remainingProposals[proposalLength:]
	}
	validationError := validateProposalNumbers(proposals, false)
	if validationError != nil {
		return nil, validationError
	}
	return &securityAssociationPayload{proposals: proposals}, nil
}

func parseTransforms(data []byte, declaredCount int) ([]transform, error) {
	transforms := make([]transform, 0, declaredCount)
	remainingTransforms := data
	for len(remainingTransforms) != 0 {
		if len(remainingTransforms) < 8 {
			return nil, E.New("truncated transform header")
		}
		transformLength := int(binary.BigEndian.Uint16(remainingTransforms[2:4]))
		if transformLength < 8 {
			return nil, E.New("invalid transform length: ", transformLength)
		}
		if transformLength > len(remainingTransforms) {
			return nil, E.New("truncated transform: declared ", transformLength, ", remaining ", len(remainingTransforms))
		}
		lastMarker := remainingTransforms[0]
		expectedLastMarker := byte(0)
		if transformLength < len(remainingTransforms) {
			expectedLastMarker = 3
		}
		if lastMarker != expectedLastMarker {
			return nil, E.New("invalid transform last marker: ", lastMarker, ", expected ", expectedLastMarker)
		}
		attributes, parseError := parseTransformAttributes(remainingTransforms[8:transformLength])
		if parseError != nil {
			return nil, parseError
		}
		transforms = append(transforms, transform{
			transformType: transformType(remainingTransforms[4]),
			id:            transformID(binary.BigEndian.Uint16(remainingTransforms[6:8])),
			attributes:    attributes,
		})
		remainingTransforms = remainingTransforms[transformLength:]
	}
	if len(transforms) != declaredCount {
		return nil, E.New("transform count mismatch: declared ", declaredCount, ", parsed ", len(transforms))
	}
	return transforms, nil
}

func parseTransformAttributes(data []byte) ([]transformAttribute, error) {
	attributes := make([]transformAttribute, 0, 1)
	seenAttributeTypes := make(map[transformAttributeType]struct{})
	remainingAttributes := data
	for len(remainingAttributes) != 0 {
		if len(remainingAttributes) < 4 {
			return nil, E.New("truncated transform attribute")
		}
		attributeField := binary.BigEndian.Uint16(remainingAttributes[0:2])
		attributeType := transformAttributeType(attributeField & 0x7fff)
		if _, loaded := seenAttributeTypes[attributeType]; loaded {
			return nil, E.New("duplicate transform attribute type: ", uint16(attributeType))
		}
		seenAttributeTypes[attributeType] = struct{}{}
		if attributeField&0x8000 != 0 {
			attributes = append(attributes, transformAttribute{
				attributeType: attributeType,
				typeValue:     true,
				value:         append([]byte(nil), remainingAttributes[2:4]...),
			})
			remainingAttributes = remainingAttributes[4:]
			continue
		}
		if attributeType == transformAttributeTypeKeyLength {
			return nil, E.New("key length transform attribute uses TLV format")
		}
		attributeLength := int(binary.BigEndian.Uint16(remainingAttributes[2:4]))
		if attributeLength > len(remainingAttributes)-4 {
			return nil, E.New("truncated TLV transform attribute: declared ", attributeLength, ", remaining ", len(remainingAttributes)-4)
		}
		attributes = append(attributes, transformAttribute{
			attributeType: attributeType,
			value:         append([]byte(nil), remainingAttributes[4:4+attributeLength]...),
		})
		remainingAttributes = remainingAttributes[4+attributeLength:]
	}
	return attributes, nil
}

func validateProposalSPI(proposalProtocol protocolID, spi []byte) error {
	switch proposalProtocol {
	case protocolIDIKE:
		if len(spi) != 0 && len(spi) != 8 {
			return E.New("IKE proposal SPI length is not 0 or 8: ", len(spi))
		}
	case protocolIDAH, protocolIDESP:
		if len(spi) != 4 {
			return E.New("AH/ESP proposal SPI length is not 4: ", len(spi))
		}
	default:
		return E.New("invalid proposal protocol ID: ", uint8(proposalProtocol))
	}
	return nil
}

func validateProposalNumbers(proposals []proposal, offered bool) error {
	if len(proposals) == 0 || len(proposals) > int(^uint8(0)) {
		return E.New("invalid security association proposal count: ", len(proposals))
	}
	for proposalIndex := range proposals {
		proposalNumber := proposals[proposalIndex].number
		if proposalNumber == 0 {
			return E.New("proposal number is zero")
		}
		if !offered && len(proposals) == 1 {
			return nil
		}
		expectedNumber := proposalIndex + 1
		if int(proposalNumber) != expectedNumber {
			return E.New("non-consecutive proposal number: ", proposalNumber, ", expected ", expectedNumber)
		}
	}
	return nil
}
