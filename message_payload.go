package ikev2

import (
	"encoding/binary"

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
	if len(data) < 5 {
		return nil, E.New("truncated key exchange payload")
	}
	diffieHellmanGroup := binary.BigEndian.Uint16(data[0:2])
	if diffieHellmanGroup == 0 {
		return nil, E.New("zero key exchange group")
	}
	return &keyExchangePayload{
		diffieHellmanGroup: diffieHellmanGroup,
		keyExchangeData:    append([]byte(nil), data[4:]...),
	}, nil
}

func (*noncePayload) payloadType() payloadType {
	return payloadTypeNonce
}

func (payload *noncePayload) marshalPayloadBody() []byte {
	return payload.nonce
}

func parseNoncePayload(data []byte) (*noncePayload, error) {
	if len(data) < 16 || len(data) > 256 {
		return nil, E.New("invalid nonce length: ", len(data))
	}
	return &noncePayload{nonce: append([]byte(nil), data...)}, nil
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
	notificationValue := notificationType(binary.BigEndian.Uint16(data[2:4]))
	protocolValue := protocolID(data[0])
	if spiSize == 0 {
		protocolValue = protocolIDNone
	}
	notificationData := data[4+spiSize:]
	err := validateNotifyData(notificationValue, notificationData)
	if err != nil {
		return nil, err
	}
	return &notifyPayload{
		protocolID:       protocolValue,
		notificationType: notificationValue,
		spi:              append([]byte(nil), data[4:4+spiSize]...),
		data:             append([]byte(nil), notificationData...),
	}, nil
}

func (t notificationType) isError() bool {
	return t < 16384
}

func validateNotifyData(notificationValue notificationType, data []byte) error {
	validLength := true
	switch notificationValue {
	case notificationTypeUnsupportedCriticalPayload:
		validLength = len(data) == 1
	case notificationTypeInvalidKEPayload:
		validLength = len(data) == 2
	case notificationTypeNATDetectionSourceIP, notificationTypeNATDetectionDestinationIP:
		validLength = len(data) == 20
	case notificationTypeCookie:
		validLength = len(data) >= 1 && len(data) <= 64
	case notificationTypeCookie2:
		validLength = len(data) >= 8 && len(data) <= 64
	case notificationTypeAdditionalIPv4Address:
		validLength = len(data) == 4
	case notificationTypeAdditionalIPv6Address:
		validLength = len(data) == 16
	case notificationTypeSignatureHashAlgorithms:
		validLength = len(data)%2 == 0
	case notificationTypeInvalidSyntax,
		notificationTypeNoProposalChosen,
		notificationTypeAuthenticationFailed,
		notificationTypeNoAdditionalSAs,
		notificationTypeInternalAddressFailure,
		notificationTypeFailedCPRequired,
		notificationTypeTrafficSelectorsUnacceptable,
		notificationTypeUnacceptableAddresses,
		notificationTypeTemporaryFailure,
		notificationTypeChildSANotFound,
		notificationTypeStateNotFound,
		notificationTypeInitialContact,
		notificationTypeUseTransportMode,
		notificationTypeRekeySA,
		notificationTypeMOBIKESupported,
		notificationTypeNoAdditionalAddresses,
		notificationTypeUpdateSAAddresses,
		notificationTypeNoNATsAllowed,
		notificationTypeIKEv2FragmentationSupported,
		notificationTypeIntermediateExchangeSupported:
		validLength = len(data) == 0
	}
	if !validLength {
		return E.New("invalid notification data length ", len(data), " for type ", uint16(notificationValue))
	}
	return nil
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
	identificationValue := identificationType(data[0])
	identificationData := append([]byte(nil), data[4:]...)
	validationError := validateIdentification(identificationValue, identificationData)
	if validationError != nil {
		return nil, validationError
	}
	return &identificationPayload{
		kind:               kind,
		identificationType: identificationValue,
		reserved:           [3]byte{data[1], data[2], data[3]},
		data:               identificationData,
	}, nil
}

func validateIdentification(identificationValue identificationType, data []byte) error {
	if identificationValue == 0 {
		return E.New("zero identification type")
	}
	switch identificationValue {
	case identificationTypeIPv4Address:
		if len(data) != 4 {
			return E.New("invalid IPv4 identification length: ", len(data))
		}
	case identificationTypeIPv6Address:
		if len(data) != 16 {
			return E.New("invalid IPv6 identification length: ", len(data))
		}
	case identificationTypeNull:
		if len(data) != 0 {
			return E.New("ID_NULL has identification data")
		}
	}
	return nil
}

func (*authenticationPayload) payloadType() payloadType {
	return payloadTypeAuthentication
}

func (payload *authenticationPayload) marshalPayloadBody() []byte {
	return append([]byte{byte(payload.method), 0, 0, 0}, payload.authenticationData...)
}

func parseAuthenticationPayload(data []byte) (*authenticationPayload, error) {
	if len(data) < 5 {
		return nil, E.New("truncated authentication payload")
	}
	method := authenticationMethod(data[0])
	if method == 0 {
		return nil, E.New("zero authentication method")
	}
	return &authenticationPayload{
		method:             method,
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
	if len(data) < 2 {
		return nil, E.New("truncated certificate payload")
	}
	encoding := certificateEncoding(data[0])
	if encoding == 0 {
		return nil, E.New("zero certificate encoding")
	}
	return &certificatePayload{
		encoding:        encoding,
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
	encoding := certificateEncoding(data[0])
	if encoding == 0 {
		return nil, E.New("zero certificate request encoding")
	}
	certificationAuthorities := append([]byte(nil), data[1:]...)
	if (encoding == certificateEncodingX509Signature || encoding == certificateEncodingOCSPContent) && len(certificationAuthorities)%20 != 0 {
		return nil, E.New("certificate request hash list length is not a multiple of 20: ", len(certificationAuthorities))
	}
	return &certificateRequestPayload{
		encoding:                 encoding,
		certificationAuthorities: certificationAuthorities,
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
