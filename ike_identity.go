package ikev2

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	identityPrefixDistinguishedName = "dn:"
	identityNull                    = "%null"
)

var (
	oidAttributeDomainComponent = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	oidAttributeEmailAddress    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
)

type distinguishedNameAttributeName struct {
	name          string
	attributeType asn1.ObjectIdentifier
}

var distinguishedNameAttributeNames = []distinguishedNameAttributeName{
	{"CN", asn1.ObjectIdentifier{2, 5, 4, 3}},
	{"SN", asn1.ObjectIdentifier{2, 5, 4, 4}},
	{"SERIALNUMBER", asn1.ObjectIdentifier{2, 5, 4, 5}},
	{"C", asn1.ObjectIdentifier{2, 5, 4, 6}},
	{"L", asn1.ObjectIdentifier{2, 5, 4, 7}},
	{"ST", asn1.ObjectIdentifier{2, 5, 4, 8}},
	{"STREET", asn1.ObjectIdentifier{2, 5, 4, 9}},
	{"O", asn1.ObjectIdentifier{2, 5, 4, 10}},
	{"OU", asn1.ObjectIdentifier{2, 5, 4, 11}},
	{"T", asn1.ObjectIdentifier{2, 5, 4, 12}},
	{"POSTALCODE", asn1.ObjectIdentifier{2, 5, 4, 17}},
	{"GN", asn1.ObjectIdentifier{2, 5, 4, 42}},
	{"DC", oidAttributeDomainComponent},
	{"UID", asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}},
	{"E", oidAttributeEmailAddress},
}

var distinguishedNameAttributeTypes = map[string]asn1.ObjectIdentifier{
	"CN":           {2, 5, 4, 3},
	"SN":           {2, 5, 4, 4},
	"SERIALNUMBER": {2, 5, 4, 5},
	"C":            {2, 5, 4, 6},
	"L":            {2, 5, 4, 7},
	"ST":           {2, 5, 4, 8},
	"STREET":       {2, 5, 4, 9},
	"O":            {2, 5, 4, 10},
	"OU":           {2, 5, 4, 11},
	"T":            {2, 5, 4, 12},
	"TITLE":        {2, 5, 4, 12},
	"POSTALCODE":   {2, 5, 4, 17},
	"GN":           {2, 5, 4, 42},
	"GIVENNAME":    {2, 5, 4, 42},
	"DC":           oidAttributeDomainComponent,
	"UID":          {0, 9, 2342, 19200300, 100, 1, 1},
	"E":            oidAttributeEmailAddress,
	"EMAILADDRESS": oidAttributeEmailAddress,
}

func buildIdentificationPayload(kind payloadType, configuredIdentity string) (*identificationPayload, error) {
	identityType, identityData, err := parseConfiguredIdentification(configuredIdentity)
	if err != nil {
		return nil, E.Cause(err, "parse IKE identity ", strconv.Quote(configuredIdentity))
	}
	payload := &identificationPayload{
		kind:               kind,
		identificationType: identityType,
		data:               identityData,
	}
	err = validateIdentificationSemantics(payload)
	if err != nil {
		return nil, E.Cause(err, "parse IKE identity ", strconv.Quote(configuredIdentity))
	}
	return payload, nil
}

func parseConfiguredIdentification(configuredIdentity string) (identificationType, []byte, error) {
	switch {
	case configuredIdentity == "":
		return 0, nil, E.New("empty IKE identity")
	case configuredIdentity == identityNull:
		return identificationTypeNull, nil, nil
	case strings.HasPrefix(configuredIdentity, identityPrefixDistinguishedName):
		distinguishedName, err := parseDistinguishedName(configuredIdentity[len(identityPrefixDistinguishedName):])
		if err != nil {
			return 0, nil, err
		}
		return identificationTypeASN1DN, distinguishedName, nil
	case strings.HasPrefix(configuredIdentity, "@#"):
		keyID, err := hex.DecodeString(configuredIdentity[2:])
		if err != nil {
			return 0, nil, E.Cause(err, "decode hexadecimal key ID")
		}
		return identificationTypeKeyID, keyID, nil
	case strings.HasPrefix(configuredIdentity, "@@"):
		return identificationTypeRFC822, []byte(configuredIdentity[2:]), nil
	case strings.HasPrefix(configuredIdentity, "@"):
		return identificationTypeFQDN, []byte(configuredIdentity[1:]), nil
	}
	address, err := netip.ParseAddr(configuredIdentity)
	if err == nil {
		identity := newAddressIdentification(0, address)
		return identity.identificationType, identity.data, nil
	}
	if strings.Contains(configuredIdentity, "@") {
		return identificationTypeRFC822, []byte(configuredIdentity), nil
	}
	return identificationTypeFQDN, []byte(configuredIdentity), nil
}

func newAddressIdentification(kind payloadType, address netip.Addr) *identificationPayload {
	address = address.Unmap()
	if address.Is4() {
		addressData := address.As4()
		return &identificationPayload{kind: kind, identificationType: identificationTypeIPv4Address, data: addressData[:]}
	}
	addressData := address.As16()
	return &identificationPayload{kind: kind, identificationType: identificationTypeIPv6Address, data: addressData[:]}
}

func buildEAPInitiatorIdentity(identity string) *identificationPayload {
	payload := &identificationPayload{
		kind:               payloadTypeIdentificationInitiator,
		identificationType: identificationTypeFQDN,
		data:               []byte(identity),
	}
	if strings.Contains(identity, "@") {
		payload.identificationType = identificationTypeRFC822
	}
	if validateIdentificationSemantics(payload) != nil {
		payload.identificationType = identificationTypeKeyID
	}
	return payload
}

func identificationText(payload *identificationPayload) string {
	switch payload.identificationType {
	case identificationTypeIPv4Address, identificationTypeIPv6Address:
		address, loaded := netip.AddrFromSlice(payload.data)
		if !loaded {
			return "#" + hex.EncodeToString(payload.data)
		}
		return address.Unmap().String()
	case identificationTypeFQDN, identificationTypeRFC822:
		return string(payload.data)
	case identificationTypeKeyID:
		return "#" + hex.EncodeToString(payload.data)
	case identificationTypeASN1DN:
		sequence, err := unmarshalDistinguishedName(payload.data)
		if err != nil {
			return "#" + hex.EncodeToString(payload.data)
		}
		return formatDistinguishedName(sequence)
	case identificationTypeNull:
		return identityNull
	default:
		return "#" + hex.EncodeToString(payload.data)
	}
}

func validateIdentificationSemantics(payload *identificationPayload) error {
	switch payload.identificationType {
	case identificationTypeIPv4Address, identificationTypeIPv6Address, identificationTypeNull:
		return nil
	case identificationTypeFQDN:
		if len(payload.data) == 0 {
			return E.New("empty FQDN identification")
		}
		for dataIndex, character := range payload.data {
			if character < 0x21 || character > 0x7e {
				return E.New("invalid FQDN identification character at offset ", dataIndex)
			}
		}
		return nil
	case identificationTypeRFC822:
		if len(payload.data) == 0 || !utf8.Valid(payload.data) {
			return E.New("invalid RFC822 identification")
		}
		dataIndex := bytes.IndexAny(payload.data, "\x00\r\n")
		if dataIndex != -1 {
			return E.New("invalid RFC822 identification terminator at offset ", dataIndex)
		}
		return nil
	case identificationTypeKeyID:
		if len(payload.data) == 0 {
			return E.New("empty key ID identification")
		}
		return nil
	case identificationTypeASN1DN:
		_, err := unmarshalDistinguishedName(payload.data)
		return err
	default:
		return E.New("unsupported IKE identity type: ", uint8(payload.identificationType))
	}
}

func equalIdentifications(left *identificationPayload, right *identificationPayload) bool {
	if left.identificationType != right.identificationType {
		return false
	}
	switch left.identificationType {
	case identificationTypeFQDN, identificationTypeRFC822:
		return strings.EqualFold(string(left.data), string(right.data))
	case identificationTypeASN1DN:
		return equalDistinguishedNames(left.data, right.data)
	default:
		return bytes.Equal(left.data, right.data)
	}
}

func unmarshalDistinguishedName(data []byte) (pkix.RDNSequence, error) {
	var sequence pkix.RDNSequence
	remaining, err := asn1.Unmarshal(data, &sequence)
	if err != nil {
		return nil, E.Cause(err, "parse ASN.1 DN identification")
	}
	if len(remaining) != 0 {
		return nil, E.New("trailing data after ASN.1 DN identification")
	}
	return sequence, nil
}

func equalDistinguishedNames(left []byte, right []byte) bool {
	if bytes.Equal(left, right) {
		return true
	}
	leftSequence, err := unmarshalDistinguishedName(left)
	if err != nil {
		return false
	}
	rightSequence, err := unmarshalDistinguishedName(right)
	if err != nil {
		return false
	}
	return slices.EqualFunc(leftSequence, rightSequence, func(leftSet pkix.RelativeDistinguishedNameSET, rightSet pkix.RelativeDistinguishedNameSET) bool {
		if len(leftSet) != len(rightSet) {
			return false
		}
		return !slices.ContainsFunc(leftSet, func(leftAttribute pkix.AttributeTypeAndValue) bool {
			return !slices.ContainsFunc(rightSet, func(rightAttribute pkix.AttributeTypeAndValue) bool {
				return equalDistinguishedNameAttributes(leftAttribute, rightAttribute)
			})
		})
	})
}

func equalDistinguishedNameAttributes(left pkix.AttributeTypeAndValue, right pkix.AttributeTypeAndValue) bool {
	if !left.Type.Equal(right.Type) {
		return false
	}
	leftString, leftIsString := left.Value.(string)
	rightString, rightIsString := right.Value.(string)
	if leftIsString && rightIsString {
		return strings.EqualFold(leftString, rightString)
	}
	return reflect.DeepEqual(left.Value, right.Value)
}

func parseDistinguishedName(text string) ([]byte, error) {
	var (
		sequence pkix.RDNSequence
		current  pkix.RelativeDistinguishedNameSET
	)
	remaining := text
	for {
		attribute, separator, rest, err := parseDistinguishedNameAttribute(remaining)
		if err != nil {
			return nil, err
		}
		current = append(current, attribute)
		if separator != '+' {
			sequence = append(sequence, current)
			current = nil
		}
		if separator == 0 {
			break
		}
		remaining = rest
	}
	distinguishedName, err := asn1.Marshal(sequence)
	if err != nil {
		return nil, E.Cause(err, "encode distinguished name")
	}
	return distinguishedName, nil
}

func parseDistinguishedNameAttribute(text string) (pkix.AttributeTypeAndValue, byte, string, error) {
	typeText, valueText, found := strings.Cut(text, "=")
	if !found {
		return pkix.AttributeTypeAndValue{}, 0, "", E.New("missing '=' in distinguished name attribute ", strconv.Quote(text))
	}
	attributeType, err := parseDistinguishedNameAttributeType(strings.TrimSpace(typeText))
	if err != nil {
		return pkix.AttributeTypeAndValue{}, 0, "", err
	}
	valueText = strings.TrimLeft(valueText, " ")
	if strings.HasPrefix(valueText, "#") {
		valueEnd := strings.IndexAny(valueText, ",+")
		if valueEnd == -1 {
			valueEnd = len(valueText)
		}
		encodedValue, err := hex.DecodeString(strings.TrimRight(valueText[1:valueEnd], " "))
		if err != nil {
			return pkix.AttributeTypeAndValue{}, 0, "", E.Cause(err, "decode hexadecimal distinguished name value")
		}
		var value asn1.RawValue
		remaining, err := asn1.Unmarshal(encodedValue, &value)
		if err != nil || len(remaining) != 0 {
			return pkix.AttributeTypeAndValue{}, 0, "", E.New("invalid BER distinguished name value")
		}
		separator, rest := distinguishedNameSeparator(valueText, valueEnd)
		return pkix.AttributeTypeAndValue{Type: attributeType, Value: value}, separator, rest, nil
	}
	var (
		value          []byte
		trailingSpaces int
		valueEnd       int
	)
	for valueEnd = 0; valueEnd < len(valueText); valueEnd++ {
		character := valueText[valueEnd]
		if character == ',' || character == '+' {
			break
		}
		if character != '\\' {
			if character == ' ' {
				trailingSpaces++
			} else {
				trailingSpaces = 0
			}
			value = append(value, character)
			continue
		}
		trailingSpaces = 0
		valueEnd++
		if valueEnd == len(valueText) {
			return pkix.AttributeTypeAndValue{}, 0, "", E.New("dangling escape in distinguished name value")
		}
		if strings.IndexByte(" \"#+,;<=>\\", valueText[valueEnd]) != -1 {
			value = append(value, valueText[valueEnd])
			continue
		}
		if valueEnd+1 == len(valueText) {
			return pkix.AttributeTypeAndValue{}, 0, "", E.New("invalid escape in distinguished name value")
		}
		decoded, err := hex.DecodeString(valueText[valueEnd : valueEnd+2])
		if err != nil {
			return pkix.AttributeTypeAndValue{}, 0, "", E.New("invalid escape in distinguished name value")
		}
		value = append(value, decoded[0])
		valueEnd++
	}
	value = value[:len(value)-trailingSpaces]
	if !utf8.Valid(value) {
		return pkix.AttributeTypeAndValue{}, 0, "", E.New("distinguished name value is not valid UTF-8")
	}
	separator, rest := distinguishedNameSeparator(valueText, valueEnd)
	return pkix.AttributeTypeAndValue{Type: attributeType, Value: distinguishedNameValue(attributeType, string(value))}, separator, rest, nil
}

func distinguishedNameSeparator(text string, index int) (byte, string) {
	if index >= len(text) {
		return 0, ""
	}
	return text[index], text[index+1:]
}

func parseDistinguishedNameAttributeType(name string) (asn1.ObjectIdentifier, error) {
	attributeType, loaded := distinguishedNameAttributeTypes[strings.ToUpper(name)]
	if loaded {
		return attributeType, nil
	}
	components := strings.Split(name, ".")
	if len(components) < 2 {
		return nil, E.New("unknown distinguished name attribute type ", strconv.Quote(name))
	}
	attributeType = make(asn1.ObjectIdentifier, len(components))
	for componentIndex, component := range components {
		value, err := strconv.ParseUint(component, 10, 31)
		if err != nil {
			return nil, E.New("unknown distinguished name attribute type ", strconv.Quote(name))
		}
		attributeType[componentIndex] = int(value)
	}
	return attributeType, nil
}

func distinguishedNameValue(attributeType asn1.ObjectIdentifier, value string) any {
	if (attributeType.Equal(oidAttributeDomainComponent) || attributeType.Equal(oidAttributeEmailAddress)) && isASCII(value) {
		return asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte(value)}
	}
	return value
}

func isASCII(value string) bool {
	return !strings.ContainsFunc(value, func(character rune) bool {
		return character >= utf8.RuneSelf
	})
}

func formatDistinguishedName(sequence pkix.RDNSequence) string {
	var builder strings.Builder
	for setIndex, set := range sequence {
		if setIndex > 0 {
			builder.WriteString(", ")
		}
		for attributeIndex, attribute := range set {
			if attributeIndex > 0 {
				builder.WriteByte('+')
			}
			nameIndex := slices.IndexFunc(distinguishedNameAttributeNames, func(candidate distinguishedNameAttributeName) bool {
				return candidate.attributeType.Equal(attribute.Type)
			})
			if nameIndex != -1 {
				builder.WriteString(distinguishedNameAttributeNames[nameIndex].name)
			} else {
				builder.WriteString(attribute.Type.String())
			}
			builder.WriteByte('=')
			value, isString := attribute.Value.(string)
			if !isString {
				encodedValue, err := asn1.Marshal(attribute.Value)
				if err == nil {
					builder.WriteByte('#')
					builder.WriteString(hex.EncodeToString(encodedValue))
					continue
				}
				value = ""
			}
			builder.WriteString(escapeDistinguishedNameValue(value))
		}
	}
	return builder.String()
}

func escapeDistinguishedNameValue(value string) string {
	var builder strings.Builder
	for index := 0; index < len(value); index++ {
		character := value[index]
		switch {
		case strings.IndexByte(",+\"\\<>;=", character) != -1,
			character == '#' && index == 0,
			character == ' ' && (index == 0 || index == len(value)-1):
			builder.WriteByte('\\')
			builder.WriteByte(character)
		case character < 0x20 || character == 0x7f:
			builder.WriteByte('\\')
			builder.WriteString(hex.EncodeToString([]byte{character}))
		default:
			builder.WriteByte(character)
		}
	}
	return builder.String()
}
