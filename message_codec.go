package ikev2

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

const (
	ikeHeaderLength          = 28
	ikeEncryptedHeaderLength = ikeHeaderLength + 4
)

type ikeProtectedMessage struct {
	header       ikeHeader
	firstPayload payloadType
	payloadData  []byte
	payloads     []payloadBody
}

type unsupportedCriticalPayloadError struct {
	payloadType payloadType
}

func (e *unsupportedCriticalPayloadError) Error() string {
	return F.ToString("unsupported critical payload type: ", uint8(e.payloadType))
}

func (message *ikeMessage) marshalBinary() []byte {
	firstPayload, payloadData := marshalPayloads(message.payloads)
	message.header.nextPayload = firstPayload
	message.header.length = uint32(ikeHeaderLength + len(payloadData))
	encodedMessage := make([]byte, ikeHeaderLength, message.header.length)
	putIKEHeader(encodedMessage, message.header)
	encodedMessage = append(encodedMessage, payloadData...)
	message.raw = encodedMessage
	return encodedMessage
}

func putIKEHeader(packet []byte, header ikeHeader) {
	binary.BigEndian.PutUint64(packet[0:8], header.initiatorSPI)
	binary.BigEndian.PutUint64(packet[8:16], header.responderSPI)
	packet[16] = byte(header.nextPayload)
	packet[17] = 2 << 4
	packet[18] = byte(header.exchangeType)
	packet[19] = header.flags
	binary.BigEndian.PutUint32(packet[20:24], header.messageID)
	binary.BigEndian.PutUint32(packet[24:28], header.length)
}

func parseIKEHeader(data []byte) (ikeHeader, error) {
	if len(data) < ikeHeaderLength {
		return ikeHeader{}, E.New("truncated IKE header: ", len(data), " bytes")
	}
	declaredLength := binary.BigEndian.Uint32(data[24:28])
	if uint64(declaredLength) != uint64(len(data)) {
		return ikeHeader{}, E.New("IKE message length mismatch: declared ", declaredLength, ", received ", len(data))
	}
	if data[17]>>4 != 2 {
		return ikeHeader{}, E.New("unsupported IKE major version: ", data[17]>>4)
	}
	header := ikeHeader{
		initiatorSPI: binary.BigEndian.Uint64(data[0:8]),
		responderSPI: binary.BigEndian.Uint64(data[8:16]),
		nextPayload:  payloadType(data[16]),
		exchangeType: exchangeType(data[18]),
		flags:        data[19],
		messageID:    binary.BigEndian.Uint32(data[20:24]),
		length:       declaredLength,
	}
	validationError := validateIKEHeader(header)
	if validationError != nil {
		return ikeHeader{}, validationError
	}
	return header, nil
}

func parseIKEMessage(data []byte) (*ikeMessage, error) {
	header, err := parseIKEHeader(data)
	if err != nil {
		return nil, err
	}
	payloads, parseError := parsePayloads(header.nextPayload, data[ikeHeaderLength:])
	if parseError != nil {
		return nil, E.Cause(parseError, "parse IKE payloads")
	}
	return &ikeMessage{
		header:   header,
		payloads: payloads,
		raw:      append([]byte(nil), data...),
	}, nil
}

func validateIKEHeader(header ikeHeader) error {
	if header.initiatorSPI == 0 {
		return E.New("zero IKE initiator SPI")
	}
	if header.exchangeType == exchangeTypeIKESAInit {
		if header.messageID != 0 {
			return E.New("IKE_SA_INIT message ID is not zero: ", header.messageID)
		}
		if header.flags&ikeFlagResponse == 0 {
			if header.flags&ikeFlagInitiator == 0 {
				return E.New("IKE_SA_INIT request has responder role flag")
			}
			if header.responderSPI != 0 {
				return E.New("IKE_SA_INIT request has non-zero responder SPI")
			}
		} else if header.flags&ikeFlagInitiator != 0 {
			return E.New("IKE_SA_INIT response has initiator role flag")
		}
	} else if header.responderSPI == 0 {
		return E.New("zero IKE responder SPI outside IKE_SA_INIT")
	}
	return nil
}

func marshalPayloads(payloads []payloadBody) (payloadType, []byte) {
	if len(payloads) == 0 {
		return payloadTypeNone, nil
	}
	var encodedPayloads []byte
	for payloadIndex, payload := range payloads {
		nextType := payloadTypeNone
		if payloadIndex+1 < len(payloads) {
			nextType = payloads[payloadIndex+1].payloadType()
		}
		body := payload.marshalPayloadBody()
		encodedPayloads = append(encodedPayloads, byte(nextType), 0)
		encodedPayloads = binary.BigEndian.AppendUint16(encodedPayloads, uint16(4+len(body)))
		encodedPayloads = append(encodedPayloads, body...)
	}
	return payloads[0].payloadType(), encodedPayloads
}

func parsePayloads(firstPayload payloadType, data []byte) ([]payloadBody, error) {
	payloads := make([]payloadBody, 0, 4)
	currentType := firstPayload
	remaining := data
	for currentType != payloadTypeNone {
		if len(remaining) < 4 {
			return nil, E.New("truncated generic payload header for type ", uint8(currentType))
		}
		nextType := payloadType(remaining[0])
		critical := remaining[1]&0x80 != 0
		declaredLength := int(binary.BigEndian.Uint16(remaining[2:4]))
		if declaredLength < 4 || declaredLength > len(remaining) {
			return nil, E.New("invalid payload length ", declaredLength, " for type ", uint8(currentType))
		}
		body, known, parseError := parsePayloadBody(currentType, remaining[4:declaredLength])
		if parseError != nil {
			return nil, E.Cause(parseError, "parse payload ", uint8(currentType))
		}
		if !known && critical {
			return nil, &unsupportedCriticalPayloadError{payloadType: currentType}
		}
		if known {
			payloads = append(payloads, body)
		}
		remaining = remaining[declaredLength:]
		currentType = nextType
	}
	if len(remaining) != 0 {
		return nil, E.New("trailing bytes after payload chain: ", len(remaining))
	}
	return payloads, nil
}

func parsePayloadBody(currentType payloadType, data []byte) (payloadBody, bool, error) {
	switch currentType {
	case payloadTypeSecurityAssociation:
		body, parseError := parseSecurityAssociationPayload(data)
		return body, true, parseError
	case payloadTypeKeyExchange:
		body, parseError := parseKeyExchangePayload(data)
		return body, true, parseError
	case payloadTypeIdentificationInitiator, payloadTypeIdentificationResponder:
		body, parseError := parseIdentificationPayload(currentType, data)
		return body, true, parseError
	case payloadTypeCertificate:
		body, parseError := parseCertificatePayload(data)
		return body, true, parseError
	case payloadTypeCertificateRequest:
		body, parseError := parseCertificateRequestPayload(data)
		return body, true, parseError
	case payloadTypeAuthentication:
		body, parseError := parseAuthenticationPayload(data)
		return body, true, parseError
	case payloadTypeNonce:
		body, parseError := parseNoncePayload(data)
		return body, true, parseError
	case payloadTypeNotify:
		body, parseError := parseNotifyPayload(data)
		return body, true, parseError
	case payloadTypeDelete:
		body, parseError := parseDeletePayload(data)
		return body, true, parseError
	case payloadTypeVendorID:
		return &vendorIDPayload{vendorID: append([]byte(nil), data...)}, true, nil
	case payloadTypeTrafficSelectorInitiator, payloadTypeTrafficSelectorResponder:
		body, parseError := parseTrafficSelectorPayload(currentType, data)
		return body, true, parseError
	case payloadTypeConfiguration:
		body, parseError := parseConfigurationPayload(data)
		return body, true, parseError
	case payloadTypeExtensibleAuthentication:
		body, parseError := parseExtensibleAuthenticationPayload(data)
		return body, true, parseError
	default:
		return nil, false, nil
	}
}
