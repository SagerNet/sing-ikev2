package ikev2

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

type configurationPayload struct {
	configurationType configurationType
	attributes        []configurationAttribute
}

type configurationAttribute struct {
	attributeType configurationAttributeType
	value         []byte
}

func (*configurationPayload) payloadType() payloadType {
	return payloadTypeConfiguration
}

func (payload *configurationPayload) marshalPayloadBody() []byte {
	encodedPayload := []byte{byte(payload.configurationType), 0, 0, 0}
	for _, attribute := range payload.attributes {
		encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(attribute.attributeType))
		encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(len(attribute.value)))
		encodedPayload = append(encodedPayload, attribute.value...)
	}
	return encodedPayload
}

func parseConfigurationPayload(data []byte) (*configurationPayload, error) {
	if len(data) < 4 {
		return nil, E.New("truncated configuration payload")
	}
	configurationTypeValue := configurationType(data[0])
	if configurationTypeValue < configurationTypeRequest || configurationTypeValue > configurationTypeAck {
		return nil, E.New("invalid configuration type: ", uint8(configurationTypeValue))
	}
	attributes := make([]configurationAttribute, 0, 2)
	remainingAttributes := data[4:]
	for len(remainingAttributes) != 0 {
		if len(remainingAttributes) < 4 {
			return nil, E.New("truncated configuration attribute")
		}
		attributeType := configurationAttributeType(binary.BigEndian.Uint16(remainingAttributes[0:2]) & 0x7fff)
		attributeLength := int(binary.BigEndian.Uint16(remainingAttributes[2:4]))
		if attributeLength > len(remainingAttributes)-4 {
			return nil, E.New("truncated configuration attribute: declared ", attributeLength, ", remaining ", len(remainingAttributes)-4)
		}
		attributeValue := configurationAttribute{
			attributeType: attributeType,
			value:         append([]byte(nil), remainingAttributes[4:4+attributeLength]...),
		}
		validationError := validateConfigurationAttribute(attributeValue)
		if validationError != nil {
			return nil, validationError
		}
		attributes = append(attributes, attributeValue)
		remainingAttributes = remainingAttributes[4+attributeLength:]
	}
	return &configurationPayload{
		configurationType: configurationTypeValue,
		attributes:        attributes,
	}, nil
}

func validateConfigurationAttribute(attributeValue configurationAttribute) error {
	if attributeValue.attributeType == 0 || uint16(attributeValue.attributeType) > 0x7fff {
		return E.New("invalid configuration attribute type: ", uint16(attributeValue.attributeType))
	}
	valueLength := len(attributeValue.value)
	if valueLength == 0 {
		return nil
	}
	validLength := true
	switch attributeValue.attributeType {
	case configurationAttributeTypeInternalIPv4Address,
		configurationAttributeTypeInternalIPv4Netmask,
		configurationAttributeTypeInternalIPv4DNS,
		configurationAttributeTypeInternalIPv4NBNS,
		configurationAttributeTypeInternalAddressExpiry,
		configurationAttributeTypeInternalIPv4DHCP:
		validLength = valueLength == 4
	case configurationAttributeTypeInternalIPv6Address:
		validLength = valueLength == 17
	case configurationAttributeTypeInternalIPv6DNS,
		configurationAttributeTypeInternalIPv6DHCP:
		validLength = valueLength == 16
	case configurationAttributeTypeInternalIPv4Subnet:
		validLength = valueLength == 8
	case configurationAttributeTypeSupportedAttributes:
		validLength = valueLength%2 == 0
	case configurationAttributeTypeInternalIPv6Subnet:
		validLength = valueLength == 17
	case configurationAttributeTypeInternalDNSSECTA:
		validLength = valueLength > 4
	}
	if !validLength {
		return E.New("invalid configuration attribute length ", valueLength, " for type ", uint16(attributeValue.attributeType))
	}
	return nil
}
