package ikev2

import (
	"bytes"
	"encoding/binary"
	"maps"
	"slices"
	"strings"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"

	"golang.org/x/crypto/chacha20poly1305"
)

type ikeCryptoSuite struct {
	encryption            transformID
	encryptionKeyLen      int
	integrity             transformID
	pseudorandom          transformID
	diffieHellman         transformID
	additionalKeyExchange transformID
}

type childCryptoSuite struct {
	encryption       transformID
	encryptionKeyLen int
	integrity        transformID
}

type invalidKeyExchangeError struct {
	group transformID
}

func (e *invalidKeyExchangeError) Error() string {
	return F.ToString("acceptable proposal requires key exchange group ", uint16(e.group))
}

func buildDefaultIKEProposals(postQuantum PostQuantumKeyExchangeMode) []proposal {
	classicalTransforms := [][]transform{
		slices.Concat(
			cryptoEncryptionTransforms(transformIDEncryptionAESGCM16),
			cryptoPseudorandomTransforms(),
			cryptoDiffieHellmanTransforms(),
		),
		slices.Concat(
			cryptoEncryptionTransforms(transformIDEncryptionChaCha20Poly1305),
			cryptoPseudorandomTransforms(),
			cryptoDiffieHellmanTransforms(),
		),
		slices.Concat(
			cryptoEncryptionTransforms(transformIDEncryptionAESCBC),
			cryptoIntegrityTransforms(),
			cryptoPseudorandomTransforms(),
			cryptoDiffieHellmanTransforms(),
		),
	}
	var proposals []proposal
	if postQuantum != PostQuantumKeyExchangeDisabled {
		for _, transforms := range classicalTransforms {
			proposals = append(proposals, proposal{
				number:     uint8(len(proposals) + 1),
				protocolID: protocolIDIKE,
				transforms: slices.Concat(transforms, cryptoAdditionalKeyExchangeTransforms()),
			})
		}
	}
	if postQuantum != PostQuantumKeyExchangeRequired {
		for _, transforms := range classicalTransforms {
			proposals = append(proposals, proposal{
				number:     uint8(len(proposals) + 1),
				protocolID: protocolIDIKE,
				transforms: transforms,
			})
		}
	}
	return proposals
}

func buildDefaultInitialChildProposals(spi uint32) []proposal {
	encodedSPI := make([]byte, 4)
	binary.BigEndian.PutUint32(encodedSPI, spi)
	return []proposal{
		{
			number:     1,
			protocolID: protocolIDESP,
			spi:        append([]byte(nil), encodedSPI...),
			transforms: slices.Concat(
				cryptoEncryptionTransforms(transformIDEncryptionAESGCM16),
				[]transform{{transformType: transformTypeExtendedSequence, id: transformIDExtendedSequenceDisabled}},
			),
		},
		{
			number:     2,
			protocolID: protocolIDESP,
			spi:        append([]byte(nil), encodedSPI...),
			transforms: slices.Concat(
				cryptoEncryptionTransforms(transformIDEncryptionChaCha20Poly1305),
				[]transform{{transformType: transformTypeExtendedSequence, id: transformIDExtendedSequenceDisabled}},
			),
		},
		{
			number:     3,
			protocolID: protocolIDESP,
			spi:        append([]byte(nil), encodedSPI...),
			transforms: slices.Concat(
				cryptoEncryptionTransforms(transformIDEncryptionAESCBC),
				cryptoIntegrityTransforms(),
				[]transform{{transformType: transformTypeExtendedSequence, id: transformIDExtendedSequenceDisabled}},
			),
		},
	}
}

func selectIKEProposal(peerProposals []proposal, peerKeyExchangeGroup transformID, postQuantum PostQuantumKeyExchangeMode) (proposal, ikeCryptoSuite, error) {
	err := validateProposalNumbers(peerProposals, true)
	if err != nil {
		return proposal{}, ikeCryptoSuite{}, err
	}
	attemptedModes := []PostQuantumKeyExchangeMode{postQuantum}
	if postQuantum == PostQuantumKeyExchangePreferred {
		attemptedModes = []PostQuantumKeyExchangeMode{PostQuantumKeyExchangeRequired, PostQuantumKeyExchangeDisabled}
	}
	localProposals := buildDefaultIKEProposals(PostQuantumKeyExchangeDisabled)
	if cryptoDiffieHellmanAllowed(peerKeyExchangeGroup) {
		for _, mode := range attemptedModes {
			selected, suite, found := selectIKEProposalForMode(peerProposals, localProposals, mode, peerKeyExchangeGroup)
			if found {
				return selected, suite, nil
			}
		}
	}
	for _, mode := range attemptedModes {
		_, suite, found := selectIKEProposalForMode(peerProposals, localProposals, mode, 0)
		if found {
			return proposal{}, ikeCryptoSuite{}, &invalidKeyExchangeError{group: suite.diffieHellman}
		}
	}
	return proposal{}, ikeCryptoSuite{}, E.New("no acceptable proposal, received: ", formatProposals(peerProposals))
}

func selectIKEProposalForMode(peerProposals []proposal, localProposals []proposal, postQuantum PostQuantumKeyExchangeMode, keyExchangeGroup transformID) (proposal, ikeCryptoSuite, bool) {
	for _, localProposal := range localProposals {
		localTransforms := localProposal.transforms
		if keyExchangeGroup != 0 {
			localTransforms = common.Filter(localTransforms, func(candidate transform) bool {
				return candidate.transformType != transformTypeDiffieHellman || candidate.id == keyExchangeGroup
			})
		}
		for _, peerProposal := range peerProposals {
			if peerProposal.protocolID != protocolIDIKE || peerProposal.number == 0 || len(peerProposal.spi) != 0 {
				continue
			}
			peerBase, peerAdditional := splitAdditionalKeyExchangeTransforms(peerProposal.transforms)
			selectedTransforms, matched := selectGroupedTransforms(localTransforms, peerBase)
			if !matched {
				continue
			}
			additional, accepted := selectInitialAdditionalKeyExchanges(peerAdditional, postQuantum)
			if !accepted {
				continue
			}
			selected := proposal{
				number:     peerProposal.number,
				protocolID: protocolIDIKE,
				transforms: append(selectedTransforms, additional...),
			}
			suite, err := ikeCryptoSuiteFromSelection(selected)
			if err == nil && ikeCryptoSuiteAllowed(suite) {
				return selected, suite, true
			}
		}
	}
	return proposal{}, ikeCryptoSuite{}, false
}

func selectInitialAdditionalKeyExchanges(offered []transform, postQuantum PostQuantumKeyExchangeMode) ([]transform, bool) {
	offeredTypes := additionalKeyExchangeTransformTypes(offered)
	if postQuantum == PostQuantumKeyExchangeRequired && !slices.Contains(offeredTypes, transformTypeAdditionalKeyExchange1) {
		return nil, false
	}
	selected := make([]transform, 0, len(offeredTypes))
	for _, transformTypeValue := range offeredTypes {
		if transformTypeValue == transformTypeAdditionalKeyExchange1 && postQuantum == PostQuantumKeyExchangeRequired {
			method := common.Find(defaultKeyEncapsulationPreference, func(candidate transformID) bool {
				return additionalKeyExchangeOffers(offered, transformTypeValue, candidate)
			})
			if method == transformIDKeyExchangeNone {
				return nil, false
			}
			selected = append(selected, transform{transformType: transformTypeValue, id: method})
			continue
		}
		if !additionalKeyExchangeOffers(offered, transformTypeValue, transformIDKeyExchangeNone) {
			return nil, false
		}
		selected = append(selected, transform{transformType: transformTypeValue, id: transformIDKeyExchangeNone})
	}
	return selected, true
}

func verifyIKEProposalSelection(offeredProposals []proposal, selectedProposals []proposal, localKeyExchangeGroup transformID) (ikeCryptoSuite, error) {
	if len(selectedProposals) != 1 {
		return ikeCryptoSuite{}, E.New("IKE response must contain exactly one proposal: ", len(selectedProposals))
	}
	selected := selectedProposals[0]
	if selected.protocolID != protocolIDIKE || len(selected.spi) != 0 {
		return ikeCryptoSuite{}, E.New("invalid selected IKE proposal protocol or SPI")
	}
	err := verifyCryptoSelectionWasOffered(offeredProposals, selected)
	if err != nil {
		return ikeCryptoSuite{}, err
	}
	suite, err := ikeCryptoSuiteFromSelection(selected)
	if err != nil {
		return ikeCryptoSuite{}, err
	}
	if !ikeCryptoSuiteAllowed(suite) {
		return ikeCryptoSuite{}, E.New("selected IKE proposal is outside fixed policy")
	}
	if suite.diffieHellman != localKeyExchangeGroup {
		return ikeCryptoSuite{}, E.New("selected IKE DH group does not match local key exchange: ", uint16(suite.diffieHellman), " != ", uint16(localKeyExchangeGroup))
	}
	return suite, nil
}

func selectInitialChildProposal(peerProposals []proposal, inboundSPI uint32) (proposal, childCryptoSuite, uint32, error) {
	localProposals := buildDefaultInitialChildProposals(inboundSPI)
	responseSPI := make([]byte, 4)
	binary.BigEndian.PutUint32(responseSPI, inboundSPI)
	selected, err := selectCryptoProposal(peerProposals, localProposals, protocolIDESP, responseSPI)
	if err != nil {
		return proposal{}, childCryptoSuite{}, 0, err
	}
	suite, err := childCryptoSuiteFromSelection(selected)
	if err != nil {
		return proposal{}, childCryptoSuite{}, 0, err
	}
	peerProposal := common.Find(peerProposals, func(candidate proposal) bool {
		return candidate.number == selected.number && candidate.protocolID == protocolIDESP && len(candidate.spi) == 4
	})
	return selected, suite, binary.BigEndian.Uint32(peerProposal.spi), nil
}

func verifyInitialChildProposalSelection(offeredProposals []proposal, selectedProposals []proposal) (childCryptoSuite, uint32, error) {
	if len(selectedProposals) != 1 {
		return childCryptoSuite{}, 0, E.New("Child SA response must contain exactly one proposal: ", len(selectedProposals))
	}
	selected := selectedProposals[0]
	if selected.protocolID != protocolIDESP || len(selected.spi) != 4 || binary.BigEndian.Uint32(selected.spi) == 0 {
		return childCryptoSuite{}, 0, E.New("invalid selected Child SA proposal protocol or SPI")
	}
	err := verifyCryptoSelectionWasOffered(offeredProposals, selected)
	if err != nil {
		return childCryptoSuite{}, 0, err
	}
	suite, err := childCryptoSuiteFromSelection(selected)
	if err != nil {
		return childCryptoSuite{}, 0, err
	}
	if !childCryptoSuiteAllowed(suite) {
		return childCryptoSuite{}, 0, E.New("selected Child SA proposal is outside fixed policy")
	}
	return suite, binary.BigEndian.Uint32(selected.spi), nil
}

func selectCryptoProposal(peerProposals []proposal, localProposals []proposal, expectedProtocol protocolID, responseSPI []byte) (proposal, error) {
	numberingError := validateProposalNumbers(peerProposals, true)
	if numberingError != nil {
		return proposal{}, numberingError
	}
	for localIndex := range localProposals {
		localProposal := localProposals[localIndex]
		for peerIndex := range peerProposals {
			peerProposal := peerProposals[peerIndex]
			if peerProposal.protocolID != expectedProtocol || peerProposal.number == 0 {
				continue
			}
			if expectedProtocol == protocolIDIKE {
				if len(peerProposal.spi) != 0 {
					continue
				}
			} else if len(peerProposal.spi) != 4 || binary.BigEndian.Uint32(peerProposal.spi) == 0 {
				continue
			}
			selectedTransforms, matched := selectGroupedTransforms(localProposal.transforms, peerProposal.transforms)
			if !matched {
				continue
			}
			selected := proposal{
				number:     peerProposal.number,
				protocolID: expectedProtocol,
				spi:        append([]byte(nil), responseSPI...),
				transforms: selectedTransforms,
			}
			if expectedProtocol == protocolIDIKE {
				suite, suiteError := ikeCryptoSuiteFromSelection(selected)
				if suiteError == nil && ikeCryptoSuiteAllowed(suite) {
					return selected, nil
				}
			} else {
				suite, suiteError := childCryptoSuiteFromSelection(selected)
				if suiteError == nil && childCryptoSuiteAllowed(suite) {
					return selected, nil
				}
			}
		}
	}
	return proposal{}, E.New("no acceptable proposal, received: ", formatProposals(peerProposals))
}

func selectGroupedTransforms(localTransforms []transform, peerTransforms []transform) ([]transform, bool) {
	if proposalHasMixedEncryptionFamilies(peerTransforms) {
		return nil, false
	}
	localTypes := cryptoTransformTypes(localTransforms)
	peerTypes := cryptoTransformTypes(peerTransforms)
	localUsesAEAD := proposalContainsAEAD(localTransforms)
	if localUsesAEAD {
		if _, hasIntegrity := peerTypes[transformTypeIntegrity]; hasIntegrity {
			if !proposalHasOnlyIntegrityNone(peerTransforms) {
				return nil, false
			}
			delete(peerTypes, transformTypeIntegrity)
		}
	}
	_, localHasExtendedSequence := localTypes[transformTypeExtendedSequence]
	_, peerHasExtendedSequence := peerTypes[transformTypeExtendedSequence]
	peerOmitsDisabledExtendedSequence := localHasExtendedSequence && !peerHasExtendedSequence && proposalHasTransform(localTransforms, transformTypeExtendedSequence, transformIDExtendedSequenceDisabled)
	if peerOmitsDisabledExtendedSequence {
		peerTypes[transformTypeExtendedSequence] = struct{}{}
	}
	if !maps.Equal(localTypes, peerTypes) {
		return nil, false
	}
	selected := make([]transform, 0, len(localTypes))
	seenTypes := make(map[transformType]struct{}, len(localTypes))
	for localIndex := range localTransforms {
		localTransform := localTransforms[localIndex]
		if _, loaded := seenTypes[localTransform.transformType]; loaded {
			continue
		}
		for peerIndex := range peerTransforms {
			peerTransform := peerTransforms[peerIndex]
			if cryptoTransformsEqual(localTransform, peerTransform) {
				selected = append(selected, cloneCryptoTransform(peerTransform))
				seenTypes[localTransform.transformType] = struct{}{}
				break
			}
		}
		if localTransform.transformType == transformTypeExtendedSequence && peerOmitsDisabledExtendedSequence {
			seenTypes[localTransform.transformType] = struct{}{}
		}
	}
	return selected, len(seenTypes) == len(localTypes)
}

func verifyCryptoSelectionWasOffered(offeredProposals []proposal, selected proposal) error {
	offeredIndex := slices.IndexFunc(offeredProposals, func(candidate proposal) bool {
		return candidate.number == selected.number && candidate.protocolID == selected.protocolID
	})
	if offeredIndex < 0 {
		return E.New("selected proposal number was not offered: ", selected.number)
	}
	offered := &offeredProposals[offeredIndex]
	if proposalHasMixedEncryptionFamilies(offered.transforms) {
		return E.New("offered proposal mixes AEAD and non-AEAD encryption")
	}
	if proposalContainsAEAD(offered.transforms) && proposalContainsTransformType(offered.transforms, transformTypeIntegrity) && !proposalHasOnlyIntegrityNone(offered.transforms) {
		return E.New("offered AEAD proposal contains a non-NONE integrity transform")
	}
	if selected.protocolID == protocolIDIKE {
		if len(offered.spi) != 0 {
			return E.New("offered IKE proposal has an invalid SPI")
		}
	} else if len(offered.spi) != 4 || binary.BigEndian.Uint32(offered.spi) == 0 {
		return E.New("offered Child SA proposal has an invalid SPI")
	}
	seenTypes := make(map[transformType]struct{}, len(selected.transforms))
	for selectedIndex := range selected.transforms {
		selectedTransform := selected.transforms[selectedIndex]
		if _, loaded := seenTypes[selectedTransform.transformType]; loaded {
			return E.New("selected proposal contains multiple transforms of type: ", uint8(selectedTransform.transformType))
		}
		seenTypes[selectedTransform.transformType] = struct{}{}
		matched := slices.ContainsFunc(offered.transforms, func(offeredTransform transform) bool {
			return cryptoTransformsEqual(selectedTransform, offeredTransform)
		})
		if !matched && selectedTransform.transformType == transformTypeIntegrity && selectedTransform.id == transformIDIntegrityNone && proposalContainsAEAD(selected.transforms) && proposalContainsAEAD(offered.transforms) {
			matched = true
		}
		if !matched && selectedTransform.transformType == transformTypeExtendedSequence && selectedTransform.id == transformIDExtendedSequenceDisabled && selected.protocolID == protocolIDESP && !proposalContainsTransformType(offered.transforms, transformTypeExtendedSequence) {
			matched = true
		}
		if !matched {
			return E.New("selected transform was not offered: type ", uint8(selectedTransform.transformType), ", id ", uint16(selectedTransform.id))
		}
	}
	for _, transformTypeValue := range additionalKeyExchangeTransformTypes(offered.transforms) {
		_, selectedType := seenTypes[transformTypeValue]
		if !selectedType && !additionalKeyExchangeOffers(offered.transforms, transformTypeValue, transformIDKeyExchangeNone) {
			return E.New("selected proposal omits mandatory additional key exchange type: ", uint8(transformTypeValue))
		}
	}
	return nil
}

func ikeCryptoSuiteFromSelection(selected proposal) (ikeCryptoSuite, error) {
	if selected.protocolID != protocolIDIKE || len(selected.spi) != 0 {
		return ikeCryptoSuite{}, E.New("invalid IKE proposal selection")
	}
	var suite ikeCryptoSuite
	seenTypes := make(map[transformType]struct{}, len(selected.transforms))
	for transformIndex := range selected.transforms {
		selectedTransform := selected.transforms[transformIndex]
		if _, loaded := seenTypes[selectedTransform.transformType]; loaded {
			return ikeCryptoSuite{}, E.New("multiple selected IKE transforms of type: ", uint8(selectedTransform.transformType))
		}
		seenTypes[selectedTransform.transformType] = struct{}{}
		switch selectedTransform.transformType {
		case transformTypeEncryption:
			keyLength, err := cryptoEncryptionKeyLength(selectedTransform)
			if err != nil {
				return ikeCryptoSuite{}, err
			}
			suite.encryption = selectedTransform.id
			suite.encryptionKeyLen = keyLength
		case transformTypeIntegrity:
			if len(selectedTransform.attributes) != 0 {
				return ikeCryptoSuite{}, E.New("IKE integrity transform has attributes")
			}
			suite.integrity = selectedTransform.id
		case transformTypePseudorandom:
			if len(selectedTransform.attributes) != 0 {
				return ikeCryptoSuite{}, E.New("IKE PRF transform has attributes")
			}
			suite.pseudorandom = selectedTransform.id
		case transformTypeDiffieHellman:
			if len(selectedTransform.attributes) != 0 {
				return ikeCryptoSuite{}, E.New("IKE DH transform has attributes")
			}
			suite.diffieHellman = selectedTransform.id
		case transformTypeAdditionalKeyExchange1:
			if len(selectedTransform.attributes) != 0 {
				return ikeCryptoSuite{}, E.New("IKE additional key exchange transform has attributes")
			}
			suite.additionalKeyExchange = selectedTransform.id
		default:
			if selectedTransform.transformType > transformTypeAdditionalKeyExchange1 && selectedTransform.transformType <= transformTypeAdditionalKeyExchange7 &&
				selectedTransform.id == transformIDKeyExchangeNone && len(selectedTransform.attributes) == 0 {
				continue
			}
			return ikeCryptoSuite{}, E.New("invalid selected IKE transform type: ", uint8(selectedTransform.transformType))
		}
	}
	if suite.encryption == 0 || suite.pseudorandom == 0 || suite.diffieHellman == 0 {
		return ikeCryptoSuite{}, E.New("selected IKE proposal is missing a required transform")
	}
	if cryptoEncryptionIsAEAD(suite.encryption) {
		_, hasIntegrity := seenTypes[transformTypeIntegrity]
		if hasIntegrity && suite.integrity != transformIDIntegrityNone {
			return ikeCryptoSuite{}, E.New("IKE AEAD selection contains an integrity transform")
		}
	} else if suite.encryption == transformIDEncryptionAESCBC {
		if _, hasIntegrity := seenTypes[transformTypeIntegrity]; !hasIntegrity {
			return ikeCryptoSuite{}, E.New("IKE CBC selection is missing an integrity transform")
		}
	}
	return suite, nil
}

func childCryptoSuiteFromSelection(selected proposal) (childCryptoSuite, error) {
	if selected.protocolID != protocolIDESP || len(selected.spi) != 4 || binary.BigEndian.Uint32(selected.spi) == 0 {
		return childCryptoSuite{}, E.New("invalid Child SA proposal selection")
	}
	var suite childCryptoSuite
	seenTypes := make(map[transformType]struct{}, len(selected.transforms))
	for transformIndex := range selected.transforms {
		selectedTransform := selected.transforms[transformIndex]
		if _, loaded := seenTypes[selectedTransform.transformType]; loaded {
			return childCryptoSuite{}, E.New("multiple selected Child SA transforms of type: ", uint8(selectedTransform.transformType))
		}
		seenTypes[selectedTransform.transformType] = struct{}{}
		switch selectedTransform.transformType {
		case transformTypeEncryption:
			keyLength, err := cryptoEncryptionKeyLength(selectedTransform)
			if err != nil {
				return childCryptoSuite{}, err
			}
			suite.encryption = selectedTransform.id
			suite.encryptionKeyLen = keyLength
		case transformTypeIntegrity:
			if len(selectedTransform.attributes) != 0 {
				return childCryptoSuite{}, E.New("Child SA integrity transform has attributes")
			}
			suite.integrity = selectedTransform.id
		case transformTypeExtendedSequence:
			if selectedTransform.id != transformIDExtendedSequenceDisabled || len(selectedTransform.attributes) != 0 {
				return childCryptoSuite{}, E.New("Child SA selection enables ESN or has invalid ESN attributes")
			}
		default:
			return childCryptoSuite{}, E.New("invalid selected Child SA transform type: ", uint8(selectedTransform.transformType))
		}
	}
	if suite.encryption == 0 {
		return childCryptoSuite{}, E.New("selected Child SA proposal is missing encryption")
	}
	if cryptoEncryptionIsAEAD(suite.encryption) {
		_, hasIntegrity := seenTypes[transformTypeIntegrity]
		if hasIntegrity && suite.integrity != transformIDIntegrityNone {
			return childCryptoSuite{}, E.New("Child SA AEAD selection contains an integrity transform")
		}
	} else if suite.encryption == transformIDEncryptionAESCBC {
		if _, hasIntegrity := seenTypes[transformTypeIntegrity]; !hasIntegrity {
			return childCryptoSuite{}, E.New("Child SA CBC selection is missing an integrity transform")
		}
	}
	return suite, nil
}

func ikeCryptoSuiteAllowed(suite ikeCryptoSuite) bool {
	if !cryptoEncryptionAllowed(suite.encryption, suite.encryptionKeyLen) || !cryptoPseudorandomAllowed(suite.pseudorandom) || !cryptoDiffieHellmanAllowed(suite.diffieHellman) {
		return false
	}
	if suite.additionalKeyExchange != transformIDKeyExchangeNone && !cryptoKeyEncapsulationAllowed(suite.additionalKeyExchange) {
		return false
	}
	if cryptoEncryptionIsAEAD(suite.encryption) {
		return suite.integrity == 0
	}
	return cryptoIntegrityAllowed(suite.integrity)
}

func childCryptoSuiteAllowed(suite childCryptoSuite) bool {
	if !cryptoEncryptionAllowed(suite.encryption, suite.encryptionKeyLen) {
		return false
	}
	if cryptoEncryptionIsAEAD(suite.encryption) {
		return suite.integrity == 0
	}
	return cryptoIntegrityAllowed(suite.integrity)
}

func cryptoEncryptionAllowed(encryption transformID, keyLength int) bool {
	switch encryption {
	case transformIDEncryptionAESCBC, transformIDEncryptionAESGCM16:
		return keyLength == 16 || keyLength == 32
	case transformIDEncryptionChaCha20Poly1305:
		return keyLength == chacha20poly1305.KeySize
	default:
		return false
	}
}

func cryptoEncryptionIsAEAD(encryption transformID) bool {
	return encryption == transformIDEncryptionAESGCM16 || encryption == transformIDEncryptionChaCha20Poly1305
}

func cryptoEncryptionSaltLength(encryption transformID) int {
	if cryptoEncryptionIsAEAD(encryption) {
		return 4
	}
	return 0
}

func cryptoIntegrityAllowed(integrity transformID) bool {
	return integrity == transformIDIntegrityHMACSHA256128 || integrity == transformIDIntegrityHMACSHA384192 || integrity == transformIDIntegrityHMACSHA512256
}

func cryptoPseudorandomAllowed(pseudorandom transformID) bool {
	return pseudorandom == transformIDPseudorandomHMACSHA256 || pseudorandom == transformIDPseudorandomHMACSHA384 || pseudorandom == transformIDPseudorandomHMACSHA512
}

func cryptoDiffieHellmanAllowed(group transformID) bool {
	return group == transformIDDiffieHellmanCurve25519 || group == transformIDDiffieHellmanECP384 || group == transformIDDiffieHellmanECP256 || group == transformIDDiffieHellmanMODP2048
}

func cryptoEncryptionTransforms(encryption transformID) []transform {
	if encryption == transformIDEncryptionChaCha20Poly1305 {
		return []transform{{transformType: transformTypeEncryption, id: encryption}}
	}
	return []transform{
		cryptoEncryptionTransform(encryption, 256),
		cryptoEncryptionTransform(encryption, 128),
	}
}

func cryptoEncryptionTransform(encryption transformID, keyLengthBits uint16) transform {
	if encryption == transformIDEncryptionChaCha20Poly1305 {
		return transform{transformType: transformTypeEncryption, id: encryption}
	}
	attributeValue := make([]byte, 2)
	binary.BigEndian.PutUint16(attributeValue, keyLengthBits)
	return transform{
		transformType: transformTypeEncryption,
		id:            encryption,
		attributes: []transformAttribute{{
			attributeType: transformAttributeTypeKeyLength,
			typeValue:     true,
			value:         attributeValue,
		}},
	}
}

func cryptoIntegrityTransforms() []transform {
	return []transform{
		{transformType: transformTypeIntegrity, id: transformIDIntegrityHMACSHA256128},
		{transformType: transformTypeIntegrity, id: transformIDIntegrityHMACSHA384192},
		{transformType: transformTypeIntegrity, id: transformIDIntegrityHMACSHA512256},
	}
}

func cryptoPseudorandomTransforms() []transform {
	return []transform{
		{transformType: transformTypePseudorandom, id: transformIDPseudorandomHMACSHA256},
		{transformType: transformTypePseudorandom, id: transformIDPseudorandomHMACSHA384},
		{transformType: transformTypePseudorandom, id: transformIDPseudorandomHMACSHA512},
	}
}

func cryptoDiffieHellmanTransforms() []transform {
	return []transform{
		{transformType: transformTypeDiffieHellman, id: transformIDDiffieHellmanCurve25519},
		{transformType: transformTypeDiffieHellman, id: transformIDDiffieHellmanECP384},
		{transformType: transformTypeDiffieHellman, id: transformIDDiffieHellmanECP256},
		{transformType: transformTypeDiffieHellman, id: transformIDDiffieHellmanMODP2048},
	}
}

func cryptoAdditionalKeyExchangeTransforms() []transform {
	return []transform{
		{transformType: transformTypeAdditionalKeyExchange1, id: transformIDKeyExchangeMLKEM1024},
		{transformType: transformTypeAdditionalKeyExchange1, id: transformIDKeyExchangeMLKEM768},
	}
}

func cryptoRekeyAdditionalKeyExchangeTransforms(method transformID, postQuantum PostQuantumKeyExchangeMode) []transform {
	if method == transformIDKeyExchangeNone || !cryptoKeyEncapsulationAllowed(method) ||
		postQuantum == PostQuantumKeyExchangeDisabled {
		return nil
	}
	transforms := []transform{{transformType: transformTypeAdditionalKeyExchange1, id: method}}
	if postQuantum != PostQuantumKeyExchangeRequired {
		transforms = append(transforms, transform{transformType: transformTypeAdditionalKeyExchange1, id: transformIDKeyExchangeNone})
	}
	return transforms
}

var defaultKeyEncapsulationPreference = []transformID{transformIDKeyExchangeMLKEM1024, transformIDKeyExchangeMLKEM768}

func splitAdditionalKeyExchangeTransforms(transforms []transform) ([]transform, []transform) {
	base := make([]transform, 0, len(transforms))
	additional := make([]transform, 0, len(transforms))
	for _, candidate := range transforms {
		if candidate.transformType >= transformTypeAdditionalKeyExchange1 && candidate.transformType <= transformTypeAdditionalKeyExchange7 {
			additional = append(additional, candidate)
			continue
		}
		base = append(base, candidate)
	}
	return base, additional
}

func additionalKeyExchangeTransformTypes(transforms []transform) []transformType {
	var types []transformType
	for candidate := transformTypeAdditionalKeyExchange1; candidate <= transformTypeAdditionalKeyExchange7; candidate++ {
		if proposalContainsTransformType(transforms, candidate) {
			types = append(types, candidate)
		}
	}
	return types
}

func additionalKeyExchangeOffers(transforms []transform, transformTypeValue transformType, method transformID) bool {
	return slices.ContainsFunc(transforms, func(candidate transform) bool {
		return candidate.transformType == transformTypeValue && candidate.id == method && len(candidate.attributes) == 0
	})
}

func selectAdditionalKeyExchanges(offered []transform, enabled bool) ([]additionalKeyExchange, []transform, bool) {
	var selections []additionalKeyExchange
	var selectedTransforms []transform
	usedMethods := make(map[transformID]struct{}, len(offered))
	offeredTypes := additionalKeyExchangeTransformTypes(offered)
	for typeIndex := range offeredTypes {
		transformTypeValue := offeredTypes[typeIndex]
		selectedMethod := transformIDKeyExchangeNone
		if enabled {
			selectedMethod = common.Find(defaultKeyEncapsulationPreference, func(candidate transformID) bool {
				_, used := usedMethods[candidate]
				return !used && additionalKeyExchangeOffers(offered, transformTypeValue, candidate)
			})
		}
		if selectedMethod == transformIDKeyExchangeNone {
			if !additionalKeyExchangeOffers(offered, transformTypeValue, transformIDKeyExchangeNone) {
				return nil, nil, false
			}
			continue
		}
		usedMethods[selectedMethod] = struct{}{}
		selections = append(selections, additionalKeyExchange{transformType: transformTypeValue, method: selectedMethod})
		selectedTransforms = append(selectedTransforms, transform{transformType: transformTypeValue, id: selectedMethod})
	}
	return selections, selectedTransforms, true
}

func verifyAdditionalKeyExchangeSelection(selected []transform) ([]additionalKeyExchange, error) {
	var selections []additionalKeyExchange
	usedMethods := make(map[transformID]struct{}, len(selected))
	seenTypes := make(map[transformType]struct{}, len(selected))
	for candidate := transformTypeAdditionalKeyExchange1; candidate <= transformTypeAdditionalKeyExchange7; candidate++ {
		for transformIndex := range selected {
			selectedTransform := selected[transformIndex]
			if selectedTransform.transformType != candidate {
				continue
			}
			if _, loaded := seenTypes[candidate]; loaded {
				return nil, E.New("multiple selected additional key exchange transforms of type: ", uint8(candidate))
			}
			seenTypes[candidate] = struct{}{}
			if len(selectedTransform.attributes) != 0 {
				return nil, E.New("selected additional key exchange transform has attributes")
			}
			if selectedTransform.id == transformIDKeyExchangeNone {
				continue
			}
			if !cryptoKeyEncapsulationAllowed(selectedTransform.id) {
				return nil, E.New("selected additional key exchange method is outside fixed policy: ", uint16(selectedTransform.id))
			}
			if _, loaded := usedMethods[selectedTransform.id]; loaded {
				return nil, E.New("selected additional key exchange methods are duplicated: ", uint16(selectedTransform.id))
			}
			usedMethods[selectedTransform.id] = struct{}{}
			selections = append(selections, additionalKeyExchange{transformType: candidate, method: selectedTransform.id})
		}
	}
	return selections, nil
}

func cryptoEncryptionKeyLength(selectedTransform transform) (int, error) {
	switch selectedTransform.id {
	case transformIDEncryptionAESCBC, transformIDEncryptionAESGCM16:
		if len(selectedTransform.attributes) != 1 {
			return 0, E.New("AES transform must contain exactly one key-length attribute")
		}
		keyLengthBits, err := cryptoKeyLengthAttribute(selectedTransform.attributes[0])
		if err != nil {
			return 0, err
		}
		if keyLengthBits != 128 && keyLengthBits != 256 {
			return 0, E.New("unsupported AES key length: ", keyLengthBits)
		}
		return int(keyLengthBits / 8), nil
	case transformIDEncryptionChaCha20Poly1305:
		if len(selectedTransform.attributes) == 0 {
			return chacha20poly1305.KeySize, nil
		}
		if len(selectedTransform.attributes) != 1 {
			return 0, E.New("ChaCha20-Poly1305 transform contains multiple attributes")
		}
		keyLengthBits, err := cryptoKeyLengthAttribute(selectedTransform.attributes[0])
		if err != nil {
			return 0, err
		}
		if int(keyLengthBits) != chacha20poly1305.KeySize*8 {
			return 0, E.New("unsupported ChaCha20-Poly1305 key length: ", keyLengthBits)
		}
		return chacha20poly1305.KeySize, nil
	default:
		return 0, E.New("unsupported encryption transform: ", uint16(selectedTransform.id))
	}
}

func cryptoKeyLengthAttribute(attribute transformAttribute) (uint16, error) {
	if attribute.attributeType != transformAttributeTypeKeyLength || !attribute.typeValue || len(attribute.value) != 2 {
		return 0, E.New("invalid key-length attribute")
	}
	return binary.BigEndian.Uint16(attribute.value), nil
}

func cryptoTransformTypes(transforms []transform) map[transformType]struct{} {
	types := make(map[transformType]struct{}, len(transforms))
	for transformIndex := range transforms {
		types[transforms[transformIndex].transformType] = struct{}{}
	}
	return types
}

func proposalHasMixedEncryptionFamilies(transforms []transform) bool {
	hasAEAD := false
	hasClassic := false
	for transformIndex := range transforms {
		candidate := transforms[transformIndex]
		if candidate.transformType != transformTypeEncryption {
			continue
		}
		switch candidate.id {
		case transformIDEncryptionAESCCM8, transformIDEncryptionAESCCM12, transformIDEncryptionAESCCM16,
			transformIDEncryptionAESGCM8, transformIDEncryptionAESGCM12, transformIDEncryptionAESGCM16,
			transformIDEncryptionChaCha20Poly1305:
			hasAEAD = true
		default:
			hasClassic = true
		}
	}
	return hasAEAD && hasClassic
}

func proposalContainsAEAD(transforms []transform) bool {
	return slices.ContainsFunc(transforms, func(candidate transform) bool {
		if candidate.transformType != transformTypeEncryption {
			return false
		}
		switch candidate.id {
		case transformIDEncryptionAESCCM8, transformIDEncryptionAESCCM12, transformIDEncryptionAESCCM16,
			transformIDEncryptionAESGCM8, transformIDEncryptionAESGCM12, transformIDEncryptionAESGCM16,
			transformIDEncryptionChaCha20Poly1305:
			return true
		default:
			return false
		}
	})
}

func proposalHasOnlyIntegrityNone(transforms []transform) bool {
	integrityCount := 0
	for transformIndex := range transforms {
		candidate := transforms[transformIndex]
		if candidate.transformType != transformTypeIntegrity {
			continue
		}
		integrityCount++
		if candidate.id != transformIDIntegrityNone || len(candidate.attributes) != 0 {
			return false
		}
	}
	return integrityCount == 1
}

func proposalHasTransform(transforms []transform, transformTypeValue transformType, transformIDValue transformID) bool {
	return slices.ContainsFunc(transforms, func(candidate transform) bool {
		return candidate.transformType == transformTypeValue && candidate.id == transformIDValue
	})
}

func proposalContainsTransformType(transforms []transform, transformTypeValue transformType) bool {
	return slices.ContainsFunc(transforms, func(candidate transform) bool {
		return candidate.transformType == transformTypeValue
	})
}

func cryptoTransformsEqual(left transform, right transform) bool {
	if left.transformType != right.transformType || left.id != right.id {
		return false
	}
	if left.transformType == transformTypeEncryption && left.id == transformIDEncryptionChaCha20Poly1305 {
		leftKeyLength, leftError := cryptoEncryptionKeyLength(left)
		rightKeyLength, rightError := cryptoEncryptionKeyLength(right)
		return leftError == nil && rightError == nil && leftKeyLength == rightKeyLength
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

const (
	formattedProposalLimit  = 8
	formattedTransformLimit = 16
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
	if namedType >= transformTypeAdditionalKeyExchange1 && namedType <= transformTypeAdditionalKeyExchange7 {
		namedType = transformTypeDiffieHellman
	}
	name, found := transformNames[namedType][value.id]
	if !found {
		name = F.ToString(uint8(value.transformType), ":", uint16(value.id))
	}
	if namedType != value.transformType {
		name = F.ToString("ADDKE", uint8(value.transformType-transformTypeAdditionalKeyExchange1)+1, "_", name)
	}
	for _, attribute := range value.attributes {
		keyLength, err := cryptoKeyLengthAttribute(attribute)
		if err == nil {
			name = F.ToString(name, "_", keyLength)
		}
	}
	return name
}
