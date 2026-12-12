package ikev2

import (
	"encoding/binary"
	"slices"
	"strings"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type proposalKeyword struct {
	transformType transformType
	id            transformID
	keyLength     uint16
}

var proposalKeywords = map[string]proposalKeyword{
	"aes":              {transformTypeEncryption, transformIDEncryptionAESCBC, 128},
	"aes128":           {transformTypeEncryption, transformIDEncryptionAESCBC, 128},
	"aes192":           {transformTypeEncryption, transformIDEncryptionAESCBC, 192},
	"aes256":           {transformTypeEncryption, transformIDEncryptionAESCBC, 256},
	"aes128gcm":        {transformTypeEncryption, transformIDEncryptionAESGCM16, 128},
	"aes128gcm16":      {transformTypeEncryption, transformIDEncryptionAESGCM16, 128},
	"aes128gcm128":     {transformTypeEncryption, transformIDEncryptionAESGCM16, 128},
	"aes192gcm":        {transformTypeEncryption, transformIDEncryptionAESGCM16, 192},
	"aes192gcm16":      {transformTypeEncryption, transformIDEncryptionAESGCM16, 192},
	"aes192gcm128":     {transformTypeEncryption, transformIDEncryptionAESGCM16, 192},
	"aes256gcm":        {transformTypeEncryption, transformIDEncryptionAESGCM16, 256},
	"aes256gcm16":      {transformTypeEncryption, transformIDEncryptionAESGCM16, 256},
	"aes256gcm128":     {transformTypeEncryption, transformIDEncryptionAESGCM16, 256},
	"chacha20poly1305": {transformTypeEncryption, transformIDEncryptionChaCha20Poly1305, 0},
	"sha":              {transformTypeIntegrity, transformIDIntegrityHMACSHA196, 0},
	"sha1":             {transformTypeIntegrity, transformIDIntegrityHMACSHA196, 0},
	"sha256":           {transformTypeIntegrity, transformIDIntegrityHMACSHA256128, 0},
	"sha2_256":         {transformTypeIntegrity, transformIDIntegrityHMACSHA256128, 0},
	"sha384":           {transformTypeIntegrity, transformIDIntegrityHMACSHA384192, 0},
	"sha2_384":         {transformTypeIntegrity, transformIDIntegrityHMACSHA384192, 0},
	"sha512":           {transformTypeIntegrity, transformIDIntegrityHMACSHA512256, 0},
	"sha2_512":         {transformTypeIntegrity, transformIDIntegrityHMACSHA512256, 0},
	"prfsha1":          {transformTypePseudorandom, transformIDPseudorandomHMACSHA1, 0},
	"prfsha256":        {transformTypePseudorandom, transformIDPseudorandomHMACSHA256, 0},
	"prfsha384":        {transformTypePseudorandom, transformIDPseudorandomHMACSHA384, 0},
	"prfsha512":        {transformTypePseudorandom, transformIDPseudorandomHMACSHA512, 0},
	"none":             {transformTypeDiffieHellman, transformIDKeyExchangeNone, 0},
	"modpnone":         {transformTypeDiffieHellman, transformIDKeyExchangeNone, 0},
	"modp1024":         {transformTypeDiffieHellman, transformIDDiffieHellmanMODP1024, 0},
	"modp2048":         {transformTypeDiffieHellman, transformIDDiffieHellmanMODP2048, 0},
	"modp3072":         {transformTypeDiffieHellman, transformIDDiffieHellmanMODP3072, 0},
	"modp4096":         {transformTypeDiffieHellman, transformIDDiffieHellmanMODP4096, 0},
	"ecp256":           {transformTypeDiffieHellman, transformIDDiffieHellmanECP256, 0},
	"ecp384":           {transformTypeDiffieHellman, transformIDDiffieHellmanECP384, 0},
	"ecp521":           {transformTypeDiffieHellman, transformIDDiffieHellmanECP521, 0},
	"curve25519":       {transformTypeDiffieHellman, transformIDDiffieHellmanCurve25519, 0},
	"x25519":           {transformTypeDiffieHellman, transformIDDiffieHellmanCurve25519, 0},
	"mlkem768":         {transformTypeDiffieHellman, transformIDKeyExchangeMLKEM768, 0},
	"mlkem1024":        {transformTypeDiffieHellman, transformIDKeyExchangeMLKEM1024, 0},
	"noesn":            {transformTypeExtendedSequence, transformIDExtendedSequenceDisabled, 0},
}

var integrityPseudorandomFunctions = map[transformID]transformID{
	transformIDIntegrityHMACSHA196:    transformIDPseudorandomHMACSHA1,
	transformIDIntegrityHMACSHA256128: transformIDPseudorandomHMACSHA256,
	transformIDIntegrityHMACSHA384192: transformIDPseudorandomHMACSHA384,
	transformIDIntegrityHMACSHA512256: transformIDPseudorandomHMACSHA512,
}

func parseProposalKeyword(token string) (transform, error) {
	keyword, loaded := proposalKeywords[token]
	if loaded {
		if keyword.transformType == transformTypeEncryption {
			return cryptoEncryptionTransform(keyword.id, keyword.keyLength), nil
		}
		return transform{transformType: keyword.transformType, id: keyword.id}, nil
	}
	prefix, method, found := strings.Cut(token, "_")
	if !found || len(prefix) != 3 || !strings.HasPrefix(prefix, "ke") || prefix[2] < '1' || prefix[2] > '7' {
		return transform{}, E.New("unsupported algorithm: ", token)
	}
	keyword, loaded = proposalKeywords[method]
	if !loaded || keyword.transformType != transformTypeDiffieHellman {
		return transform{}, E.New("unsupported additional key exchange method: ", token)
	}
	return transform{transformType: transformTypeAdditionalKeyExchange1 + transformType(prefix[2]-'1'), id: keyword.id}, nil
}

func parseProposal(protocol protocolID, text string) (proposal, error) {
	var transforms []transform
	for token := range strings.SplitSeq(strings.ToLower(strings.TrimSpace(text)), "-") {
		parsed, err := parseProposalKeyword(token)
		if err != nil {
			return proposal{}, err
		}
		if !slices.ContainsFunc(transforms, func(existing transform) bool {
			return cryptoTransformsEqual(existing, parsed)
		}) {
			transforms = append(transforms, parsed)
		}
	}
	encryption := transformsOfType(transforms, transformTypeEncryption)
	if len(encryption) == 0 {
		return proposal{}, E.New("missing encryption algorithm")
	}
	if transformsHaveMixedEncryptionFamilies(transforms) {
		return proposal{}, E.New("AEAD and non-AEAD encryption algorithms cannot be combined")
	}
	aead := transformsContainAEAD(transforms)
	if aead {
		transforms = withoutTransformType(transforms, transformTypeIntegrity)
	} else if len(transformsOfType(transforms, transformTypeIntegrity)) == 0 {
		return proposal{}, E.New("missing integrity algorithm for non-AEAD encryption")
	}
	switch protocol {
	case protocolIDIKE:
		if len(transformsOfType(transforms, transformTypePseudorandom)) == 0 {
			for _, integrity := range transformsOfType(transforms, transformTypeIntegrity) {
				transforms = append(transforms, transform{transformType: transformTypePseudorandom, id: integrityPseudorandomFunctions[integrity.id]})
			}
		}
		if len(transformsOfType(transforms, transformTypePseudorandom)) == 0 {
			return proposal{}, E.New("missing PRF algorithm")
		}
		if len(transformsOfType(transforms, transformTypeExtendedSequence)) != 0 {
			return proposal{}, E.New("ESN is not applicable to IKE proposals")
		}
		transforms = common.Filter(transforms, func(candidate transform) bool {
			return candidate.transformType != transformTypeDiffieHellman || candidate.id != transformIDKeyExchangeNone
		})
		keyExchanges := transformsOfType(transforms, transformTypeDiffieHellman)
		if len(keyExchanges) == 0 {
			return proposal{}, E.New("missing key exchange method")
		}
		if slices.ContainsFunc(keyExchanges, func(candidate transform) bool {
			return keyEncapsulationSupported(candidate.id)
		}) {
			return proposal{}, E.New("ML-KEM can only be used as an additional key exchange in IKE proposals")
		}
	case protocolIDESP:
		transforms = withoutTransformType(transforms, transformTypePseudorandom)
		if len(transformsOfType(transforms, transformTypeExtendedSequence)) == 0 {
			transforms = append(transforms, transform{transformType: transformTypeExtendedSequence, id: transformIDExtendedSequenceDisabled})
		}
	}
	slices.SortStableFunc(transforms, func(left transform, right transform) int {
		return int(left.transformType) - int(right.transformType)
	})
	return proposal{protocolID: protocol, transforms: transforms}, nil
}

func cryptoEncryptionTransform(encryption transformID, keyLengthBits uint16) transform {
	if keyLengthBits == 0 {
		return transform{transformType: transformTypeEncryption, id: encryption}
	}
	return transform{
		transformType: transformTypeEncryption,
		id:            encryption,
		attributes: []transformAttribute{{
			attributeType: transformAttributeTypeKeyLength,
			typeValue:     true,
			value:         binary.BigEndian.AppendUint16(nil, keyLengthBits),
		}},
	}
}
