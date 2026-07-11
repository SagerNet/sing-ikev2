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
	packet []byte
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

func parseNotifyPayload(data []byte, response bool) (*notifyPayload, error) {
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
	recognized, dataValidationError := validateNotifyData(notificationValue, notificationData)
	if dataValidationError != nil {
		return nil, dataValidationError
	}
	if !recognized && (notificationValue >= 16384 || !response) {
		return nil, nil
	}
	return &notifyPayload{
		protocolID:       protocolValue,
		notificationType: notificationValue,
		spi:              append([]byte(nil), data[4:4+spiSize]...),
		data:             append([]byte(nil), notificationData...),
	}, nil
}

func validateNotifyData(notificationValue notificationType, data []byte) (bool, error) {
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
	case notificationTypeAdditionalKeyExchange:
	default:
		return false, nil
	}
	if !validLength {
		return true, E.New("invalid notification data length ", len(data), " for type ", uint16(notificationValue))
	}
	return true, nil
}

func (*vendorIDPayload) payloadType() payloadType {
	return payloadTypeVendorID
}

func (payload *vendorIDPayload) marshalPayloadBody() []byte {
	return payload.vendorID
}

func parseVendorIDPayload(data []byte) (*vendorIDPayload, error) {
	return &vendorIDPayload{vendorID: append([]byte(nil), data...)}, nil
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
	validationError := validateCertificateRequestData(encoding, certificationAuthorities)
	if validationError != nil {
		return nil, validationError
	}
	return &certificateRequestPayload{
		encoding:                 encoding,
		certificationAuthorities: certificationAuthorities,
	}, nil
}

func validateCertificateRequestData(encoding certificateEncoding, certificationAuthorities []byte) error {
	if (encoding == certificateEncodingX509Signature || encoding == certificateEncodingOCSPContent) && len(certificationAuthorities)%20 != 0 {
		return E.New("certificate request hash list length is not a multiple of 20: ", len(certificationAuthorities))
	}
	return nil
}

func (*extensibleAuthenticationPayload) payloadType() payloadType {
	return payloadTypeExtensibleAuthentication
}

func (payload *extensibleAuthenticationPayload) marshalPayloadBody() []byte {
	return payload.packet
}

func parseExtensibleAuthenticationPayload(data []byte) (*extensibleAuthenticationPayload, error) {
	validationError := validateEAPPacket(data)
	if validationError != nil {
		return nil, validationError
	}
	return &extensibleAuthenticationPayload{packet: append([]byte(nil), data...)}, nil
}

func validateEAPPacket(packet []byte) error {
	if len(packet) < 4 {
		return E.New("truncated EAP packet")
	}
	declaredLength := int(binary.BigEndian.Uint16(packet[2:4]))
	if declaredLength != len(packet) {
		return E.New("EAP packet length mismatch: declared ", declaredLength, ", actual ", len(packet))
	}
	switch packet[0] {
	case 1, 2:
		if len(packet) < 5 {
			return E.New("EAP request/response has no type")
		}
	case 3, 4:
		if len(packet) != 4 {
			return E.New("EAP success/failure has trailing data")
		}
	case 0:
		return E.New("zero EAP code")
	default:
		return E.New("unsupported EAP code: ", packet[0])
	}
	return nil
}
