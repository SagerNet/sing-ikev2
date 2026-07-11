package ikev2

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"net/netip"
	"strings"
	"unicode/utf8"

	E "github.com/sagernet/sing/common/exceptions"
)

func buildIdentificationPayload(kind payloadType, configuredIdentity string, fallbackAddress netip.Addr) (*identificationPayload, error) {
	if kind != payloadTypeIdentificationInitiator && kind != payloadTypeIdentificationResponder {
		return nil, E.New("invalid identification payload kind: ", uint8(kind))
	}
	identityType, identityData, parseError := parseConfiguredIdentification(configuredIdentity, fallbackAddress)
	if parseError != nil {
		return nil, parseError
	}
	payload := &identificationPayload{
		kind:               kind,
		identificationType: identityType,
		data:               identityData,
	}
	validationError := validateIdentificationSemantics(payload)
	if validationError != nil {
		return nil, validationError
	}
	return payload, nil
}

func parseConfiguredIdentification(configuredIdentity string, fallbackAddress netip.Addr) (identificationType, []byte, error) {
	if configuredIdentity == "" {
		if !fallbackAddress.IsValid() {
			return 0, nil, E.New("empty IKE identity without a fallback address")
		}
		return identificationFromAddress(fallbackAddress)
	}
	if strings.HasPrefix(configuredIdentity, "@#") {
		encodedIdentity, decodeError := hex.DecodeString(configuredIdentity[2:])
		if decodeError != nil {
			return 0, nil, E.Cause(decodeError, "decode hexadecimal IKE key ID")
		}
		return identificationTypeKeyID, encodedIdentity, nil
	}
	if strings.HasPrefix(configuredIdentity, "@@") {
		return identificationTypeRFC822, []byte(configuredIdentity[2:]), nil
	}
	if strings.HasPrefix(configuredIdentity, "@") {
		return identificationTypeFQDN, []byte(configuredIdentity[1:]), nil
	}
	address, addressError := netip.ParseAddr(configuredIdentity)
	if addressError == nil {
		return identificationFromAddress(address)
	}
	if strings.Contains(configuredIdentity, "@") {
		return identificationTypeRFC822, []byte(configuredIdentity), nil
	}
	if strings.Contains(configuredIdentity, ":") {
		return identificationTypeKeyID, []byte(configuredIdentity), nil
	}
	return identificationTypeFQDN, []byte(configuredIdentity), nil
}

func identificationFromAddress(address netip.Addr) (identificationType, []byte, error) {
	if !address.IsValid() {
		return 0, nil, E.New("invalid IKE identity address")
	}
	normalizedAddress := address.Unmap()
	if normalizedAddress.Is4() {
		ipv4AddressBytes := normalizedAddress.As4()
		return identificationTypeIPv4Address, ipv4AddressBytes[:], nil
	}
	ipv6AddressBytes := normalizedAddress.As16()
	return identificationTypeIPv6Address, ipv6AddressBytes[:], nil
}

func identificationText(payload *identificationPayload) string {
	if payload == nil {
		return ""
	}
	switch payload.identificationType {
	case identificationTypeIPv4Address, identificationTypeIPv6Address:
		address, addressLoaded := netip.AddrFromSlice(payload.data)
		if !addressLoaded {
			return ""
		}
		return address.Unmap().String()
	case identificationTypeFQDN, identificationTypeRFC822:
		return string(payload.data)
	case identificationTypeKeyID:
		return "#" + hex.EncodeToString(payload.data)
	case identificationTypeASN1DN:
		var rdnSequence pkix.RDNSequence
		_, unmarshalError := asn1.Unmarshal(payload.data, &rdnSequence)
		if unmarshalError != nil {
			return ""
		}
		var distinguishedName pkix.Name
		distinguishedName.FillFromRDNSequence(&rdnSequence)
		return distinguishedName.String()
	default:
		return ""
	}
}

func validateIdentificationSemantics(payload *identificationPayload) error {
	if payload == nil {
		return E.New("nil identification payload")
	}
	if payload.kind != payloadTypeIdentificationInitiator && payload.kind != payloadTypeIdentificationResponder {
		return E.New("invalid identification payload kind: ", uint8(payload.kind))
	}
	validationError := validateIdentification(payload.identificationType, payload.data)
	if validationError != nil {
		return validationError
	}
	switch payload.identificationType {
	case identificationTypeIPv4Address, identificationTypeIPv6Address:
		return nil
	case identificationTypeFQDN:
		if len(payload.data) == 0 {
			return E.New("empty FQDN identification")
		}
		for dataIndex := range payload.data {
			character := payload.data[dataIndex]
			if character < 0x21 || character > 0x7e {
				return E.New("invalid FQDN identification character at offset ", dataIndex)
			}
		}
		return nil
	case identificationTypeRFC822:
		if len(payload.data) == 0 || !utf8.Valid(payload.data) {
			return E.New("invalid RFC822 identification")
		}
		for dataIndex := range payload.data {
			switch payload.data[dataIndex] {
			case 0, '\r', '\n':
				return E.New("invalid RFC822 identification terminator at offset ", dataIndex)
			}
		}
		return nil
	case identificationTypeKeyID:
		if len(payload.data) == 0 {
			return E.New("empty key ID identification")
		}
		return nil
	case identificationTypeASN1DN:
		var distinguishedName asn1.RawValue
		remaining, err := asn1.Unmarshal(payload.data, &distinguishedName)
		if err != nil {
			return E.Cause(err, "parse ASN.1 DN identification")
		}
		if len(remaining) != 0 || distinguishedName.Class != asn1.ClassUniversal || distinguishedName.Tag != asn1.TagSequence || !distinguishedName.IsCompound {
			return E.New("invalid ASN.1 DN identification")
		}
		return nil
	default:
		return E.New("unsupported IKE identity type: ", uint8(payload.identificationType))
	}
}

func equalIdentifications(left *identificationPayload, right *identificationPayload) (bool, error) {
	leftError := validateIdentificationSemantics(left)
	if leftError != nil {
		return false, E.Cause(leftError, "validate left IKE identity")
	}
	rightError := validateIdentificationSemantics(right)
	if rightError != nil {
		return false, E.Cause(rightError, "validate right IKE identity")
	}
	if left.identificationType != right.identificationType {
		return false, nil
	}
	if left.identificationType == identificationTypeFQDN || left.identificationType == identificationTypeRFC822 {
		return strings.EqualFold(string(left.data), string(right.data)), nil
	}
	return bytes.Equal(left.data, right.data), nil
}
