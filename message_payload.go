package ikev2

import (
	"bytes"
	"encoding/binary"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
)

type keyExchangePayload struct {
	diffieHellmanGroup uint16
	keyExchangeData    []byte
}

type noncePayload struct {
	nonce []byte
}

type notifyPayload struct {
	protocolID       protocolID
	notificationType notificationType
	spi              []byte
	data             []byte
}

type vendorIDPayload struct {
	vendorID []byte
}

type identificationPayload struct {
	kind               payloadType
	identificationType identificationType
	reserved           [3]byte
	data               []byte
}

type authenticationPayload struct {
	method             authenticationMethod
	authenticationData []byte
}

type certificatePayload struct {
	encoding        certificateEncoding
	certificateData []byte
}

type certificateRequestPayload struct {
	encoding                 certificateEncoding
	certificationAuthorities []byte
}

type extensibleAuthenticationPayload struct {
	packet *eapPacket
}

type configurationPayload struct {
	configurationType configurationType
	attributes        []configurationAttribute
}

type configurationAttribute struct {
	attributeType configurationAttributeType
	value         []byte
}

type deletePayload struct {
	protocolID protocolID
	spis       [][]byte
}

func (*keyExchangePayload) payloadType() payloadType {
	return payloadTypeKeyExchange
}

func (payload *keyExchangePayload) marshalPayloadBody() []byte {
	encodedPayload := binary.BigEndian.AppendUint16(nil, payload.diffieHellmanGroup)
	encodedPayload = append(encodedPayload, 0, 0)
	return append(encodedPayload, payload.keyExchangeData...)
}

func parseKeyExchangePayload(data []byte) (*keyExchangePayload, error) {
	if len(data) < 4 {
		return nil, E.New("truncated key exchange payload")
	}
	return &keyExchangePayload{
		diffieHellmanGroup: binary.BigEndian.Uint16(data[0:2]),
		keyExchangeData:    append([]byte(nil), data[4:]...),
	}, nil
}

func (*noncePayload) payloadType() payloadType {
	return payloadTypeNonce
}

func (payload *noncePayload) marshalPayloadBody() []byte {
	return payload.nonce
}

func (*notifyPayload) payloadType() payloadType {
	return payloadTypeNotify
}

func (payload *notifyPayload) marshalPayloadBody() []byte {
	encodedPayload := []byte{byte(payload.protocolID), byte(len(payload.spi))}
	encodedPayload = binary.BigEndian.AppendUint16(encodedPayload, uint16(payload.notificationType))
	encodedPayload = append(encodedPayload, payload.spi...)
	return append(encodedPayload, payload.data...)
}

func parseNotifyPayload(data []byte) (*notifyPayload, error) {
	if len(data) < 4 {
		return nil, E.New("truncated notification payload")
	}
	spiSize := int(data[1])
	if spiSize > len(data)-4 {
		return nil, E.New("notification SPI exceeds payload length")
	}
	protocolValue := protocolID(data[0])
	if spiSize == 0 {
		protocolValue = protocolIDNone
	}
	return &notifyPayload{
		protocolID:       protocolValue,
		notificationType: notificationType(binary.BigEndian.Uint16(data[2:4])),
		spi:              append([]byte(nil), data[4:4+spiSize]...),
		data:             append([]byte(nil), data[4+spiSize:]...),
	}, nil
}

func (t notificationType) isError() bool {
	return t < 16384
}

func (*vendorIDPayload) payloadType() payloadType {
	return payloadTypeVendorID
}

func (payload *vendorIDPayload) marshalPayloadBody() []byte {
	return payload.vendorID
}

func (payload *identificationPayload) payloadType() payloadType {
	return payload.kind
}

func (payload *identificationPayload) marshalPayloadBody() []byte {
	encodedPayload := append([]byte{byte(payload.identificationType)}, payload.reserved[:]...)
	return append(encodedPayload, payload.data...)
}

func parseIdentificationPayload(kind payloadType, data []byte) (*identificationPayload, error) {
	if len(data) < 4 {
		return nil, E.New("truncated identification payload")
	}
	return &identificationPayload{
		kind:               kind,
		identificationType: identificationType(data[0]),
		reserved:           [3]byte{data[1], data[2], data[3]},
		data:               append([]byte(nil), data[4:]...),
	}, nil
}

func (*authenticationPayload) payloadType() payloadType {
	return payloadTypeAuthentication
}

func (payload *authenticationPayload) marshalPayloadBody() []byte {
	return append([]byte{byte(payload.method), 0, 0, 0}, payload.authenticationData...)
}

func parseAuthenticationPayload(data []byte) (*authenticationPayload, error) {
	if len(data) < 4 {
		return nil, E.New("truncated authentication payload")
	}
	return &authenticationPayload{
		method:             authenticationMethod(data[0]),
		authenticationData: append([]byte(nil), data[4:]...),
	}, nil
}

func (*certificatePayload) payloadType() payloadType {
	return payloadTypeCertificate
}

func (payload *certificatePayload) marshalPayloadBody() []byte {
	return append([]byte{byte(payload.encoding)}, payload.certificateData...)
}

func parseCertificatePayload(data []byte) (*certificatePayload, error) {
	if len(data) < 1 {
		return nil, E.New("truncated certificate payload")
	}
	return &certificatePayload{
		encoding:        certificateEncoding(data[0]),
		certificateData: append([]byte(nil), data[1:]...),
	}, nil
}

func (*certificateRequestPayload) payloadType() payloadType {
	return payloadTypeCertificateRequest
}

func (payload *certificateRequestPayload) marshalPayloadBody() []byte {
	return append([]byte{byte(payload.encoding)}, payload.certificationAuthorities...)
}

func parseCertificateRequestPayload(data []byte) (*certificateRequestPayload, error) {
	if len(data) < 1 {
		return nil, E.New("truncated certificate request payload")
	}
	return &certificateRequestPayload{
		encoding:                 certificateEncoding(data[0]),
		certificationAuthorities: append([]byte(nil), data[1:]...),
	}, nil
}

func (*extensibleAuthenticationPayload) payloadType() payloadType {
	return payloadTypeExtensibleAuthentication
}

func (payload *extensibleAuthenticationPayload) marshalPayloadBody() []byte {
	return payload.packet.marshalBinary()
}

func parseExtensibleAuthenticationPayload(data []byte) (*extensibleAuthenticationPayload, error) {
	packet, err := parseEAPPacket(data)
	if err != nil {
		return nil, err
	}
	return &extensibleAuthenticationPayload{packet: packet}, nil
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
	attributes := make([]configurationAttribute, 0, 8)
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
		attributes = append(attributes, configurationAttribute{
			attributeType: attributeType,
			value:         append([]byte(nil), remainingAttributes[4:4+attributeLength]...),
		})
		remainingAttributes = remainingAttributes[4+attributeLength:]
	}
	return &configurationPayload{
		configurationType: configurationType(data[0]),
		attributes:        attributes,
	}, nil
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
	spiSize := int(data[1])
	spiLength := spiSize * int(binary.BigEndian.Uint16(data[2:4]))
	if spiLength > len(data)-4 {
		return nil, E.New("truncated delete payload: declared ", spiLength, ", remaining ", len(data)-4)
	}
	payload := &deletePayload{protocolID: protocolID(data[0])}
	if spiLength != 0 {
		payload.spis = slices.Collect(slices.Chunk(bytes.Clone(data[4:4+spiLength]), spiSize))
	}
	return payload, nil
}
