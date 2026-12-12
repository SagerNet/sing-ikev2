package ikev2

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	formattedProposalLimit  = 8
	formattedTransformLimit = 24
)

var transformNames = map[transformType]map[transformID]string{
	transformTypeEncryption: {
		3: "3DES", 12: "AES_CBC", 13: "AES_CTR", 14: "AES_CCM_8", 15: "AES_CCM_12", 16: "AES_CCM_16",
		18: "AES_GCM_8", 19: "AES_GCM_12", 20: "AES_GCM_16", 28: "CHACHA20_POLY1305",
	},
	transformTypePseudorandom: {
		1: "PRF_HMAC_MD5", 2: "PRF_HMAC_SHA1", 4: "PRF_AES128_XCBC", 5: "PRF_HMAC_SHA2_256", 6: "PRF_HMAC_SHA2_384", 7: "PRF_HMAC_SHA2_512",
	},
	transformTypeIntegrity: {
		0: "NONE", 1: "HMAC_MD5_96", 2: "HMAC_SHA1_96", 5: "AES_XCBC_96", 12: "HMAC_SHA2_256_128", 13: "HMAC_SHA2_384_192", 14: "HMAC_SHA2_512_256",
	},
	transformTypeDiffieHellman: {
		0: "NONE", 1: "MODP_768", 2: "MODP_1024", 5: "MODP_1536", 14: "MODP_2048", 15: "MODP_3072", 16: "MODP_4096", 17: "MODP_6144", 18: "MODP_8192",
		19: "ECP_256", 20: "ECP_384", 21: "ECP_521", 31: "CURVE25519", 32: "CURVE448", 35: "ML_KEM_512", 36: "ML_KEM_768", 37: "ML_KEM_1024",
	},
	transformTypeExtendedSequence: {0: "NO_ESN", 1: "ESN"},
}

func formatProposals(proposals []proposal) string {
	formatted := strings.Join(common.Map(proposals[:min(len(proposals), formattedProposalLimit)], func(offered proposal) string {
		transforms := strings.Join(common.Map(offered.transforms[:min(len(offered.transforms), formattedTransformLimit)], formatTransform), "/")
		if len(offered.transforms) > formattedTransformLimit {
			transforms += "/..."
		}
		return transforms
	}), ", ")
	if len(proposals) > formattedProposalLimit {
		formatted += ", ..."
	}
	return formatted
}

func formatTransform(value transform) string {
	namedType := value.transformType
	if isKeyExchangeTransformType(namedType) {
		namedType = transformTypeDiffieHellman
	}
	name, found := transformNames[namedType][value.id]
	if !found {
		name = F.ToString(uint8(value.transformType), ":", uint16(value.id))
	}
	if namedType != value.transformType {
		name = F.ToString("KE", uint8(value.transformType-transformTypeAdditionalKeyExchange1)+1, "_", name)
	}
	for _, attribute := range value.attributes {
		if attribute.attributeType == transformAttributeTypeKeyLength && attribute.typeValue && len(attribute.value) == 2 {
			name = F.ToString(name, "_", binary.BigEndian.Uint16(attribute.value))
		}
	}
	return name
}

type ikeCryptoSuite struct {
	encryption       transformID
	encryptionKeyLen int
	integrity        transformID
	pseudorandom     transformID
	keyExchanges     keyExchangeMethods
}

type childCryptoSuite struct {
	encryption       transformID
	encryptionKeyLen int
	integrity        transformID
	keyExchanges     keyExchangeMethods
}

type ikeProposalSelection struct {
	proposal proposal
	peerSPI  uint64
	suite    ikeCryptoSuite
}

type childProposalSelection struct {
	proposal proposal
	peerSPI  uint32
	suite    childCryptoSuite
}

type invalidKeyExchangeError struct {
	group transformID
}

func (e *invalidKeyExchangeError) Error() string {
	return F.ToString("acceptable proposal requires key exchange method ", uint16(e.group))
}

func buildInvalidKeyExchangeNotification(group transformID) *notifyPayload {
	return &notifyPayload{
		notificationType: notificationTypeInvalidKEPayload,
		data:             binary.BigEndian.AppendUint16(nil, uint16(group)),
	}
}

func verifyIKEProposalSelection(offered []proposal, response []proposal) (ikeProposalSelection, error) {
	selected, err := verifyProposalSelection(offered, response, protocolIDIKE)
	if err != nil {
		return ikeProposalSelection{}, err
	}
	selection := ikeProposalSelection{proposal: selected, suite: ikeCryptoSuiteFromTransforms(selected.transforms)}
	if len(selected.spi) != 0 {
		selection.peerSPI = binary.BigEndian.Uint64(selected.spi)
		if selection.peerSPI == 0 {
			return ikeProposalSelection{}, E.New("selected IKE proposal has a zero SPI")
		}
	}
	return selection, nil
}

func verifyESPProposalSelection(offered []proposal, response []proposal) (childProposalSelection, error) {
	selected, err := verifyProposalSelection(offered, response, protocolIDESP)
	if err != nil {
		return childProposalSelection{}, err
	}
	peerSPI := binary.BigEndian.Uint32(selected.spi)
	if peerSPI == 0 {
		return childProposalSelection{}, E.New("selected ESP proposal has a zero SPI")
	}
	return childProposalSelection{proposal: selected, peerSPI: peerSPI, suite: childCryptoSuiteFromTransforms(selected.transforms)}, nil
}

func verifyProposalSelection(offered []proposal, response []proposal, protocol protocolID) (proposal, error) {
	if len(response) != 1 {
		return proposal{}, E.New("response must contain exactly one proposal: ", len(response))
	}
	selected := response[0]
	offeredIndex := slices.IndexFunc(offered, func(candidate proposal) bool {
		return candidate.number == selected.number && candidate.protocolID == selected.protocolID
	})
	if selected.protocolID != protocol || offeredIndex < 0 {
		return proposal{}, E.New("selected proposal was not offered: ", formatProposals(response))
	}
	offeredProposal := offered[offeredIndex]
	if len(selected.spi) != len(offeredProposal.spi) {
		return proposal{}, E.New("selected proposal has an invalid SPI size: ", len(selected.spi))
	}
	if slices.ContainsFunc(selected.transforms, func(candidate transform) bool {
		return candidate.transformType < transformTypeEncryption || candidate.transformType > transformTypeAdditionalKeyExchange7
	}) {
		return proposal{}, E.New("selected proposal contains an unknown transform type: ", formatProposals(response))
	}
	aead := transformsContainAEAD(offeredProposal.transforms)
	for transformTypeValue := transformTypeEncryption; transformTypeValue <= transformTypeAdditionalKeyExchange7; transformTypeValue++ {
		selectedTransforms := transformsOfType(selected.transforms, transformTypeValue)
		offeredTransforms := transformsOfType(offeredProposal.transforms, transformTypeValue)
		if len(selectedTransforms) > 1 {
			return proposal{}, E.New("selected proposal contains multiple transforms of type ", uint8(transformTypeValue))
		}
		optional := transformTypeOptional(protocol, transformTypeValue)
		if aead && transformTypeValue == transformTypeIntegrity {
			if len(selectedTransforms) != 0 && selectedTransforms[0].id != transformIDIntegrityNone {
				return proposal{}, E.New("selected AEAD proposal contains an integrity algorithm")
			}
			continue
		}
		if len(selectedTransforms) == 0 {
			if len(offeredTransforms) == 0 ||
				optional && proposalHasTransform(offeredTransforms, transformTypeValue, transformIDKeyExchangeNone) ||
				transformTypeValue == transformTypeExtendedSequence && proposalHasTransform(offeredTransforms, transformTypeValue, transformIDExtendedSequenceDisabled) {
				continue
			}
			return proposal{}, E.New("selected proposal omits transform type ", uint8(transformTypeValue))
		}
		chosen := selectedTransforms[0]
		if slices.ContainsFunc(offeredTransforms, func(candidate transform) bool {
			return cryptoTransformsEqual(candidate, chosen)
		}) || optional && len(offeredTransforms) == 0 && chosen.id == transformIDKeyExchangeNone {
			continue
		}
		return proposal{}, E.New("selected transform was not offered: ", formatTransform(chosen))
	}
	selected.transforms = common.Filter(selected.transforms, func(candidate transform) bool {
		return !(aead && candidate.transformType == transformTypeIntegrity) &&
			!(isKeyExchangeTransformType(candidate.transformType) && candidate.id == transformIDKeyExchangeNone)
	})
	return selected, nil
}

type proposalConstraint struct {
	keyExchange     transformID
	constrained     bool
	skipKeyExchange bool
	noAdditional    bool
}

func selectProposal(localProposals []proposal, peerProposals []proposal, constraint proposalConstraint) (proposal, []transform, bool) {
	for _, localProposal := range localProposals {
		for _, peerProposal := range peerProposals {
			if peerProposal.protocolID != localProposal.protocolID {
				continue
			}
			selected, matched := matchProposalTransforms(localProposal.transforms, peerProposal.transforms, localProposal.protocolID, constraint)
			if matched {
				return peerProposal, selected, true
			}
		}
	}
	return proposal{}, nil, false
}

func selectProposalWithKeyExchange(localProposals []proposal, peerProposals []proposal, peerKeyExchange transformID, constraint proposalConstraint) (proposal, []transform, error) {
	constraint.keyExchange = peerKeyExchange
	constraint.constrained = true
	peerProposal, selected, found := selectProposal(localProposals, peerProposals, constraint)
	if found {
		return peerProposal, selected, nil
	}
	constraint.constrained = false
	peerProposal, selected, found = selectProposal(localProposals, peerProposals, constraint)
	if !found {
		return proposal{}, nil, E.New("no acceptable proposal, received: ", formatProposals(peerProposals))
	}
	primary := transformsOfType(selected, transformTypeDiffieHellman)
	if len(primary) != 0 {
		return proposal{}, nil, &invalidKeyExchangeError{group: primary[0].id}
	}
	return peerProposal, selected, nil
}

func matchProposalTransforms(local []transform, peer []transform, protocol protocolID, constraint proposalConstraint) ([]transform, bool) {
	if transformsHaveMixedEncryptionFamilies(peer) || slices.ContainsFunc(peer, func(candidate transform) bool {
		return candidate.transformType < transformTypeEncryption || candidate.transformType > transformTypeAdditionalKeyExchange7
	}) {
		return nil, false
	}
	aead := transformsContainAEAD(local)
	selected := make([]transform, 0, 8)
	var usedKeyExchanges []transformID
	for transformTypeValue := transformTypeEncryption; transformTypeValue <= transformTypeAdditionalKeyExchange7; transformTypeValue++ {
		keyExchange := isKeyExchangeTransformType(transformTypeValue)
		if aead && transformTypeValue == transformTypeIntegrity || keyExchange && constraint.skipKeyExchange {
			continue
		}
		localTransforms := transformsOfType(local, transformTypeValue)
		peerTransforms := transformsOfType(peer, transformTypeValue)
		if len(localTransforms) == 0 && len(peerTransforms) == 0 {
			continue
		}
		peerOmitted := len(peerTransforms) == 0
		if transformTypeOptional(protocol, transformTypeValue) {
			none := []transform{{transformType: transformTypeValue, id: transformIDKeyExchangeNone}}
			if len(localTransforms) == 0 {
				localTransforms = none
			}
			if peerOmitted {
				peerTransforms = none
			}
		} else if transformTypeValue == transformTypeExtendedSequence && peerOmitted {
			peerTransforms = []transform{{transformType: transformTypeValue, id: transformIDExtendedSequenceDisabled}}
		}
		if keyExchange && constraint.noAdditional && transformTypeValue != transformTypeDiffieHellman {
			localTransforms = common.Filter(localTransforms, func(candidate transform) bool {
				return candidate.id == transformIDKeyExchangeNone
			})
		}
		if transformTypeValue == transformTypeDiffieHellman && constraint.constrained {
			localTransforms = common.Filter(localTransforms, func(candidate transform) bool {
				return candidate.id == constraint.keyExchange
			})
		}
		var chosen transform
		var found bool
		for _, localTransform := range localTransforms {
			if keyExchange && localTransform.id != transformIDKeyExchangeNone && slices.Contains(usedKeyExchanges, localTransform.id) {
				continue
			}
			peerIndex := slices.IndexFunc(peerTransforms, func(candidate transform) bool {
				return cryptoTransformsEqual(localTransform, candidate)
			})
			if peerIndex >= 0 {
				chosen, found = peerTransforms[peerIndex], true
				break
			}
		}
		if !found {
			return nil, false
		}
		if keyExchange {
			if chosen.id == transformIDKeyExchangeNone {
				continue
			}
			usedKeyExchanges = append(usedKeyExchanges, chosen.id)
		}
		if transformTypeValue == transformTypeExtendedSequence && peerOmitted {
			continue
		}
		selected = append(selected, cloneCryptoTransform(chosen))
	}
	return selected, true
}

func ikeCryptoSuiteFromTransforms(transforms []transform) ikeCryptoSuite {
	encryption := transformsOfType(transforms, transformTypeEncryption)[0]
	suite := ikeCryptoSuite{
		encryption:       encryption.id,
		encryptionKeyLen: cryptoEncryptionKeyLength(encryption),
		pseudorandom:     transformsOfType(transforms, transformTypePseudorandom)[0].id,
		keyExchanges:     keyExchangeMethodsFromTransforms(transforms),
	}
	if !cryptoEncryptionIsAEAD(encryption.id) {
		suite.integrity = transformsOfType(transforms, transformTypeIntegrity)[0].id
	}
	return suite
}

func childCryptoSuiteFromTransforms(transforms []transform) childCryptoSuite {
	encryption := transformsOfType(transforms, transformTypeEncryption)[0]
	suite := childCryptoSuite{
		encryption:       encryption.id,
		encryptionKeyLen: cryptoEncryptionKeyLength(encryption),
		keyExchanges:     keyExchangeMethodsFromTransforms(transforms),
	}
	if !cryptoEncryptionIsAEAD(encryption.id) {
		suite.integrity = transformsOfType(transforms, transformTypeIntegrity)[0].id
	}
	return suite
}

func keyExchangeMethodsFromTransforms(transforms []transform) keyExchangeMethods {
	var methods keyExchangeMethods
	for _, candidate := range transforms {
		switch {
		case candidate.transformType == transformTypeDiffieHellman:
			methods.primary = candidate.id
		case candidate.transformType >= transformTypeAdditionalKeyExchange1 && candidate.transformType <= transformTypeAdditionalKeyExchange7:
			methods.additional[candidate.transformType-transformTypeAdditionalKeyExchange1] = candidate.id
		}
	}
	return methods
}

func isKeyExchangeTransformType(transformTypeValue transformType) bool {
	return transformTypeValue == transformTypeDiffieHellman ||
		transformTypeValue >= transformTypeAdditionalKeyExchange1 && transformTypeValue <= transformTypeAdditionalKeyExchange7
}

func transformTypeOptional(protocol protocolID, transformTypeValue transformType) bool {
	return isKeyExchangeTransformType(transformTypeValue) && (protocol != protocolIDIKE || transformTypeValue != transformTypeDiffieHellman)
}

func cryptoEncryptionIsAEAD(encryption transformID) bool {
	switch encryption {
	case transformIDEncryptionAESCCM8, transformIDEncryptionAESCCM12, transformIDEncryptionAESCCM16,
		transformIDEncryptionAESGCM8, transformIDEncryptionAESGCM12, transformIDEncryptionAESGCM16,
		transformIDEncryptionChaCha20Poly1305:
		return true
	default:
		return false
	}
}

func cryptoEncryptionSaltLength(encryption transformID) int {
	if cryptoEncryptionIsAEAD(encryption) {
		return 4
	}
	return 0
}

func cryptoEncryptionKeyLength(encryption transform) int {
	if encryption.id == transformIDEncryptionChaCha20Poly1305 {
		return chacha20poly1305.KeySize
	}
	return int(binary.BigEndian.Uint16(encryption.attributes[0].value)) / 8
}

func transformsOfType(transforms []transform, transformTypeValue transformType) []transform {
	return common.Filter(transforms, func(candidate transform) bool {
		return candidate.transformType == transformTypeValue
	})
}

func withoutTransformType(transforms []transform, transformTypeValue transformType) []transform {
	return common.Filter(transforms, func(candidate transform) bool {
		return candidate.transformType != transformTypeValue
	})
}

func transformsContainAEAD(transforms []transform) bool {
	return slices.ContainsFunc(transforms, func(candidate transform) bool {
		return candidate.transformType == transformTypeEncryption && cryptoEncryptionIsAEAD(candidate.id)
	})
}

func transformsHaveMixedEncryptionFamilies(transforms []transform) bool {
	return transformsContainAEAD(transforms) && slices.ContainsFunc(transforms, func(candidate transform) bool {
		return candidate.transformType == transformTypeEncryption && !cryptoEncryptionIsAEAD(candidate.id)
	})
}

func proposalHasTransform(transforms []transform, transformTypeValue transformType, id transformID) bool {
	return slices.ContainsFunc(transforms, func(candidate transform) bool {
		return candidate.transformType == transformTypeValue && candidate.id == id
	})
}

func cryptoTransformsEqual(left transform, right transform) bool {
	if left.transformType != right.transformType || left.id != right.id {
		return false
	}
	if left.transformType == transformTypeEncryption && left.id == transformIDEncryptionChaCha20Poly1305 {
		return chaCha20Poly1305AttributesValid(left) && chaCha20Poly1305AttributesValid(right)
	}
	if len(left.attributes) != len(right.attributes) {
		return false
	}
	return common.All(left.attributes, func(leftAttribute transformAttribute) bool {
		return slices.ContainsFunc(right.attributes, func(rightAttribute transformAttribute) bool {
			return leftAttribute.attributeType == rightAttribute.attributeType && leftAttribute.typeValue == rightAttribute.typeValue && bytes.Equal(leftAttribute.value, rightAttribute.value)
		})
	})
}

func chaCha20Poly1305AttributesValid(encryption transform) bool {
	switch len(encryption.attributes) {
	case 0:
		return true
	case 1:
		attribute := encryption.attributes[0]
		return attribute.attributeType == transformAttributeTypeKeyLength && attribute.typeValue && len(attribute.value) == 2 &&
			int(binary.BigEndian.Uint16(attribute.value)) == chacha20poly1305.KeySize*8
	default:
		return false
	}
}

func cloneCryptoTransform(source transform) transform {
	return transform{
		transformType: source.transformType,
		id:            source.id,
		attributes: common.Map(source.attributes, func(attribute transformAttribute) transformAttribute {
			attribute.value = bytes.Clone(attribute.value)
			return attribute
		}),
	}
}
