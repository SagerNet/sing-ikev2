package ikev2

import (
	"bytes"
	"encoding/binary"
	"slices"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type rekeyExchangeKind uint8

const (
	rekeyExchangeKindChild rekeyExchangeKind = iota + 1
	rekeyExchangeKindIKE
)

type createChildSARequestKind uint8

const (
	createChildSARequestInvalid createChildSARequestKind = iota
	createChildSARequestUnsupported
	createChildSARequestChildRekey
	createChildSARequestIKERekey
)

type createChildSARekeyExchange struct {
	kind                  rekeyExchangeKind
	response              bool
	securityAssociation   *securityAssociationPayload
	keyExchange           *keyExchangePayload
	nonce                 *noncePayload
	rekeyNotification     *notifyPayload
	additionalKeyExchange *notifyPayload
	initiatorSelectors    *trafficSelectorPayload
	responderSelectors    *trafficSelectorPayload
	configuration         *configurationPayload
}

func classifyCreateChildSARequest(payloads []payloadBody) createChildSARequestKind {
	var securityAssociation *securityAssociationPayload
	var rekeyNotification *notifyPayload
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *securityAssociationPayload:
			if securityAssociation != nil {
				return createChildSARequestInvalid
			}
			securityAssociation = body
		case *notifyPayload:
			if body.notificationType != notificationTypeRekeySA {
				continue
			}
			if rekeyNotification != nil {
				return createChildSARequestInvalid
			}
			rekeyNotification = body
		}
	}
	if rekeyNotification != nil {
		if rekeyNotification.protocolID == protocolIDESP {
			return createChildSARequestChildRekey
		}
		return createChildSARequestInvalid
	}
	if securityAssociation == nil {
		return createChildSARequestInvalid
	}
	protocol, protocolError := classifyRekeyProposals(securityAssociation.proposals, false)
	if protocolError != nil {
		return createChildSARequestInvalid
	}
	if protocol == protocolIDIKE {
		return createChildSARequestIKERekey
	}
	return createChildSARequestUnsupported
}

func extractCreateChildSARekeyExchange(header ikeHeader, payloads []payloadBody) (*createChildSARekeyExchange, error) {
	exchange := &createChildSARekeyExchange{response: header.flags&ikeFlagResponse != 0}
	for _, payload := range payloads {
		switch body := payload.(type) {
		case *securityAssociationPayload:
			if exchange.securityAssociation != nil {
				return nil, E.New("multiple SA payloads in CREATE_CHILD_SA exchange")
			}
			exchange.securityAssociation = body
		case *keyExchangePayload:
			if exchange.keyExchange != nil {
				return nil, E.New("multiple KE payloads in CREATE_CHILD_SA exchange")
			}
			exchange.keyExchange = body
		case *noncePayload:
			if exchange.nonce != nil {
				return nil, E.New("multiple nonce payloads in CREATE_CHILD_SA exchange")
			}
			exchange.nonce = body
		case *trafficSelectorPayload:
			if body.kind == payloadTypeTrafficSelectorInitiator {
				if exchange.initiatorSelectors != nil {
					return nil, E.New("multiple TSi payloads in CREATE_CHILD_SA exchange")
				}
				exchange.initiatorSelectors = body
			} else {
				if exchange.responderSelectors != nil {
					return nil, E.New("multiple TSr payloads in CREATE_CHILD_SA exchange")
				}
				exchange.responderSelectors = body
			}
		case *configurationPayload:
			if exchange.configuration != nil {
				return nil, E.New("multiple CP payloads in CREATE_CHILD_SA exchange")
			}
			exchange.configuration = body
		case *notifyPayload:
			switch body.notificationType {
			case notificationTypeAdditionalKeyExchange:
				if !exchange.response {
					return nil, E.New("CREATE_CHILD_SA request contains an ADDITIONAL_KEY_EXCHANGE notification")
				}
				if exchange.additionalKeyExchange != nil {
					return nil, E.New("multiple ADDITIONAL_KEY_EXCHANGE notifications in CREATE_CHILD_SA response")
				}
				if body.protocolID != protocolIDNone || len(body.spi) != 0 || len(body.data) == 0 {
					return nil, E.New("invalid ADDITIONAL_KEY_EXCHANGE notification in CREATE_CHILD_SA response")
				}
				exchange.additionalKeyExchange = body
			case notificationTypeRekeySA:
				if exchange.rekeyNotification != nil {
					return nil, E.New("multiple REKEY_SA notifications in CREATE_CHILD_SA exchange")
				}
				exchange.rekeyNotification = body
			}
		}
	}
	if exchange.securityAssociation == nil || exchange.nonce == nil {
		return nil, E.New("CREATE_CHILD_SA rekey exchange is missing SA or nonce")
	}
	protocol, err := classifyRekeyProposals(exchange.securityAssociation.proposals, exchange.response)
	if err != nil {
		return nil, err
	}
	if protocol == protocolIDIKE {
		exchange.kind = rekeyExchangeKindIKE
		if exchange.keyExchange == nil {
			return nil, E.New("IKE rekey exchange is missing KE payload")
		}
		if exchange.rekeyNotification != nil || exchange.initiatorSelectors != nil || exchange.responderSelectors != nil || exchange.configuration != nil {
			return nil, E.New("IKE rekey exchange contains Child SA payloads")
		}
		return exchange, nil
	}
	exchange.kind = rekeyExchangeKindChild
	if exchange.initiatorSelectors == nil || exchange.responderSelectors == nil {
		return nil, E.New("Child rekey exchange is missing TSi or TSr")
	}
	if exchange.response {
		if exchange.rekeyNotification != nil {
			return nil, E.New("Child rekey response contains REKEY_SA notification")
		}
		return exchange, nil
	}
	if exchange.rekeyNotification == nil {
		return nil, E.New("Child CREATE_CHILD_SA request is not a rekey exchange")
	}
	if exchange.rekeyNotification.protocolID != protocolIDESP ||
		len(exchange.rekeyNotification.spi) != 4 ||
		binary.BigEndian.Uint32(exchange.rekeyNotification.spi) == 0 ||
		len(exchange.rekeyNotification.data) != 0 {
		return nil, E.New("invalid Child rekey REKEY_SA notification")
	}
	return exchange, nil
}

func classifyRekeyProposals(proposals []proposal, response bool) (protocolID, error) {
	if response {
		if len(proposals) != 1 {
			return protocolIDNone, E.New("CREATE_CHILD_SA response must contain one proposal selection")
		}
	} else {
		numberingError := validateProposalNumbers(proposals, true)
		if numberingError != nil {
			return protocolIDNone, numberingError
		}
	}
	protocol := proposals[0].protocolID
	if protocol != protocolIDIKE && protocol != protocolIDESP {
		return protocolIDNone, E.New("CREATE_CHILD_SA proposal has unsupported protocol: ", uint8(protocol))
	}
	for _, candidate := range proposals {
		if candidate.protocolID != protocol {
			return protocolIDNone, E.New("CREATE_CHILD_SA SA payload mixes proposal protocols")
		}
		if protocol == protocolIDIKE && (len(candidate.spi) != 8 || binary.BigEndian.Uint64(candidate.spi) == 0) {
			return protocolIDNone, E.New("IKE rekey proposal has an invalid new SPI")
		}
		if protocol == protocolIDESP && (len(candidate.spi) != 4 || binary.BigEndian.Uint32(candidate.spi) == 0) {
			return protocolIDNone, E.New("Child rekey proposal has an invalid new SPI")
		}
	}
	return protocol, nil
}

func validateEquivalentRekeyTrafficSelectors(left *trafficSelectorPayload, right *trafficSelectorPayload) error {
	err := validateTrafficSelectorSelection(left, right)
	if err != nil {
		return err
	}
	return validateTrafficSelectorSelection(right, left)
}

type childRekeyProposalSelection struct {
	proposal                proposal
	suite                   childCryptoSuite
	peerInboundSPI          uint32
	diffieHellman           transformID
	additional              []additionalKeyExchange
	invalidKeyExchangeGroup transformID
}

func buildChildRekeyProposals(suite childCryptoSuite, inboundSPI uint32, diffieHellman transformID, additional []transform) []proposal {
	encodedSPI := binary.BigEndian.AppendUint32(nil, inboundSPI)
	transforms := []transform{cryptoEncryptionTransform(suite.encryption, uint16(suite.encryptionKeyLen*8))}
	if suite.integrity != transformIDIntegrityNone {
		transforms = append(transforms, transform{transformType: transformTypeIntegrity, id: suite.integrity})
	}
	if diffieHellman != 0 {
		transforms = append(transforms, transform{transformType: transformTypeDiffieHellman, id: diffieHellman})
	}
	transforms = append(transforms, transform{transformType: transformTypeExtendedSequence, id: transformIDExtendedSequenceDisabled})
	return []proposal{{
		number:     1,
		protocolID: protocolIDESP,
		spi:        encodedSPI,
		transforms: append(transforms, additional...),
	}}
}

func selectChildRekeyProposal(
	peerProposals []proposal,
	currentSuite childCryptoSuite,
	currentDiffieHellman transformID,
	localInboundSPI uint32,
	peerKeyExchange *keyExchangePayload,
	additionalEnabled bool,
) (childRekeyProposalSelection, error) {
	var selection childRekeyProposalSelection
	if currentDiffieHellman != 0 {
		candidate, found := selectChildRekeyProposalGroup(peerProposals, currentSuite, localInboundSPI, currentDiffieHellman, additionalEnabled)
		if !found || peerKeyExchange == nil {
			return selection, E.New("no acceptable Child rekey proposal")
		}
		if transformID(peerKeyExchange.diffieHellmanGroup) != currentDiffieHellman {
			selection.invalidKeyExchangeGroup = currentDiffieHellman
			return selection, nil
		}
		return candidate, nil
	}
	if peerKeyExchange != nil {
		peerGroup := transformID(peerKeyExchange.diffieHellmanGroup)
		if cryptoDiffieHellmanAllowed(peerGroup) {
			candidate, found := selectChildRekeyProposalGroup(peerProposals, currentSuite, localInboundSPI, peerGroup, additionalEnabled)
			if found {
				return candidate, nil
			}
		}
		for _, candidateGroup := range cryptoDiffieHellmanTransforms() {
			if candidateGroup.id == peerGroup {
				continue
			}
			_, found := selectChildRekeyProposalGroup(peerProposals, currentSuite, localInboundSPI, candidateGroup.id, additionalEnabled)
			if found {
				selection.invalidKeyExchangeGroup = candidateGroup.id
				return selection, nil
			}
		}
	}
	candidate, found := selectChildRekeyProposalGroup(peerProposals, currentSuite, localInboundSPI, 0, additionalEnabled)
	if !found {
		return selection, E.New("no acceptable Child rekey proposal")
	}
	return candidate, nil
}

func selectChildRekeyProposalGroup(
	peerProposals []proposal,
	currentSuite childCryptoSuite,
	localInboundSPI uint32,
	diffieHellman transformID,
	additionalEnabled bool,
) (childRekeyProposalSelection, bool) {
	localProposal := buildChildRekeyProposals(currentSuite, localInboundSPI, diffieHellman, nil)[0]
	for _, peerProposal := range peerProposals {
		peerBase, peerAdditional := splitAdditionalKeyExchangeTransforms(peerProposal.transforms)
		selectedTransforms, matched := selectGroupedTransforms(localProposal.transforms, peerBase)
		if !matched {
			continue
		}
		additional, additionalTransforms, additionalMatched := selectAdditionalKeyExchanges(peerAdditional, additionalEnabled)
		if !additionalMatched {
			continue
		}
		selected := proposal{
			number:     peerProposal.number,
			protocolID: protocolIDESP,
			spi:        localProposal.spi,
			transforms: append(selectedTransforms, additionalTransforms...),
		}
		suite, group, _, suiteError := childCryptoSuiteFromRekeySelection(selected)
		if suiteError == nil && suite == currentSuite && group == diffieHellman {
			return childRekeyProposalSelection{
				proposal:       selected,
				suite:          suite,
				peerInboundSPI: binary.BigEndian.Uint32(peerProposal.spi),
				diffieHellman:  group,
				additional:     additional,
			}, true
		}
	}
	return childRekeyProposalSelection{}, false
}

func verifyChildRekeyProposalSelection(
	offeredProposals []proposal,
	selectedProposals []proposal,
	currentSuite childCryptoSuite,
	localKeyExchange *ikeDHKeyExchange,
	peerKeyExchange *keyExchangePayload,
) (childRekeyProposalSelection, error) {
	var selection childRekeyProposalSelection
	selected := selectedProposals[0]
	selectionError := verifyCryptoSelectionWasOffered(offeredProposals, selected)
	if selectionError != nil {
		return selection, selectionError
	}
	suite, group, additional, suiteError := childCryptoSuiteFromRekeySelection(selected)
	if suiteError != nil {
		return selection, suiteError
	}
	if suite != currentSuite {
		return selection, E.New("selected Child rekey proposal changes the Child crypto suite")
	}
	if localKeyExchange == nil {
		if group != 0 {
			return selection, E.New("selected Child rekey proposal requires unexpected PFS")
		}
	} else if group != localKeyExchange.group {
		return selection, E.New("selected Child rekey DH group does not match local key exchange: ", uint16(group), " != ", uint16(localKeyExchange.group))
	}
	if (group == 0) != (peerKeyExchange == nil) {
		return selection, E.New("selected Child rekey proposal and response KE presence do not match")
	}
	if peerKeyExchange != nil && transformID(peerKeyExchange.diffieHellmanGroup) != group {
		return selection, E.New("Child rekey response KE does not match the selected DH group")
	}
	return childRekeyProposalSelection{
		proposal:       selected,
		suite:          suite,
		peerInboundSPI: binary.BigEndian.Uint32(selected.spi),
		diffieHellman:  group,
		additional:     additional,
	}, nil
}

func childCryptoSuiteFromRekeySelection(selected proposal) (childCryptoSuite, transformID, []additionalKeyExchange, error) {
	var group transformID
	baseTransforms, additionalTransforms := splitAdditionalKeyExchangeTransforms(selected.transforms)
	additional, additionalError := verifyAdditionalKeyExchangeSelection(additionalTransforms)
	if additionalError != nil {
		return childCryptoSuite{}, 0, nil, additionalError
	}
	normalized := proposal{
		number:     selected.number,
		protocolID: selected.protocolID,
		spi:        selected.spi,
		transforms: make([]transform, 0, len(baseTransforms)),
	}
	for _, candidate := range baseTransforms {
		if candidate.transformType != transformTypeDiffieHellman {
			normalized.transforms = append(normalized.transforms, candidate)
			continue
		}
		if group != 0 {
			return childCryptoSuite{}, 0, nil, E.New("multiple selected Child rekey DH transforms")
		}
		if len(candidate.attributes) != 0 || !cryptoDiffieHellmanAllowed(candidate.id) {
			return childCryptoSuite{}, 0, nil, E.New("invalid selected Child rekey DH transform: ", uint16(candidate.id))
		}
		group = candidate.id
	}
	suite, suiteError := childCryptoSuiteFromSelection(normalized)
	if suiteError != nil {
		return childCryptoSuite{}, 0, nil, suiteError
	}
	if !childCryptoSuiteAllowed(suite) {
		return childCryptoSuite{}, 0, nil, E.New("selected Child rekey proposal is outside fixed policy")
	}
	return suite, group, additional, nil
}

type ikeRekeyProposalSelection struct {
	proposal                proposal
	suite                   ikeCryptoSuite
	peerInitiatorSPI        uint64
	additional              []additionalKeyExchange
	invalidKeyExchangeGroup transformID
}

func selectIKERekeyProposal(
	peerProposals []proposal,
	currentSuite ikeCryptoSuite,
	peerKeyExchange *keyExchangePayload,
	postQuantum PostQuantumKeyExchangeMode,
) (ikeRekeyProposalSelection, error) {
	var selection ikeRekeyProposalSelection
	peerInitiatorSPI := binary.BigEndian.Uint64(peerProposals[0].spi)
	if slices.ContainsFunc(peerProposals, func(candidate proposal) bool {
		return binary.BigEndian.Uint64(candidate.spi) != peerInitiatorSPI
	}) {
		return selection, E.New("IKE rekey proposals contain different peer SPIs")
	}
	selection.peerInitiatorSPI = peerInitiatorSPI
	basePeer := make([]proposal, len(peerProposals))
	peerAdditional := make([][]transform, len(peerProposals))
	for proposalIndex, peerProposal := range peerProposals {
		basePeer[proposalIndex] = peerProposal
		basePeer[proposalIndex].spi = nil
		basePeer[proposalIndex].transforms, peerAdditional[proposalIndex] = splitAdditionalKeyExchangeTransforms(peerProposal.transforms)
	}
	selected, selectionError := selectCryptoProposal(basePeer, []proposal{buildExactIKERekeyProposal(currentSuite, nil)}, protocolIDIKE, nil)
	if selectionError != nil {
		if ikeRekeyProposalMatchesWithoutDH(basePeer, currentSuite) {
			selection.invalidKeyExchangeGroup = currentSuite.diffieHellman
			return selection, nil
		}
		return selection, selectionError
	}
	suite, suiteError := ikeCryptoSuiteFromSelection(selected)
	if suiteError != nil {
		return selection, suiteError
	}
	if suite != rekeyComparableIKESuite(currentSuite) {
		return selection, E.New("selected IKE rekey proposal changes the IKE crypto suite")
	}
	offeredAdditional := peerAdditional[slices.IndexFunc(basePeer, func(candidate proposal) bool {
		return candidate.number == selected.number
	})]
	additional, additionalTransforms, additionalMatched := selectAdditionalKeyExchanges(offeredAdditional, postQuantum != PostQuantumKeyExchangeDisabled)
	if !additionalMatched || postQuantum == PostQuantumKeyExchangeRequired && len(additional) == 0 {
		return selection, E.New("no acceptable IKE rekey additional key exchange")
	}
	if transformID(peerKeyExchange.diffieHellmanGroup) != currentSuite.diffieHellman {
		selection.invalidKeyExchangeGroup = currentSuite.diffieHellman
		return selection, nil
	}
	selected.transforms = append(selected.transforms, additionalTransforms...)
	selection.proposal = selected
	selection.suite = currentSuite
	selection.additional = additional
	return selection, nil
}

func rekeyComparableIKESuite(suite ikeCryptoSuite) ikeCryptoSuite {
	suite.additionalKeyExchange = transformIDKeyExchangeNone
	return suite
}

func buildExactIKERekeyProposal(suite ikeCryptoSuite, additional []transform) proposal {
	transforms := []transform{cryptoEncryptionTransform(suite.encryption, uint16(suite.encryptionKeyLen*8))}
	if !cryptoEncryptionIsAEAD(suite.encryption) {
		transforms = append(transforms, transform{transformType: transformTypeIntegrity, id: suite.integrity})
	}
	transforms = append(transforms,
		transform{transformType: transformTypePseudorandom, id: suite.pseudorandom},
		transform{transformType: transformTypeDiffieHellman, id: suite.diffieHellman},
	)
	return proposal{number: 1, protocolID: protocolIDIKE, transforms: append(transforms, additional...)}
}

func verifyIKERekeyProposalSelection(
	offeredProposals []proposal,
	selectedProposals []proposal,
	localKeyExchange *ikeDHKeyExchange,
	peerKeyExchange *keyExchangePayload,
) (ikeRekeyProposalSelection, uint64, error) {
	var selection ikeRekeyProposalSelection
	selected := selectedProposals[0]
	normalizedOffered := common.Map(offeredProposals, func(offered proposal) proposal {
		offered.spi = nil
		return offered
	})
	normalizedSelected := selected
	normalizedSelected.spi = nil
	selectionError := verifyCryptoSelectionWasOffered(normalizedOffered, normalizedSelected)
	if selectionError != nil {
		return selection, 0, selectionError
	}
	baseTransforms, additionalTransforms := splitAdditionalKeyExchangeTransforms(normalizedSelected.transforms)
	additional, additionalError := verifyAdditionalKeyExchangeSelection(additionalTransforms)
	if additionalError != nil {
		return selection, 0, additionalError
	}
	normalizedSelected.transforms = baseTransforms
	suite, suiteError := ikeCryptoSuiteFromSelection(normalizedSelected)
	if suiteError != nil {
		return selection, 0, suiteError
	}
	if !ikeCryptoSuiteAllowed(suite) {
		return selection, 0, E.New("selected IKE rekey proposal is outside fixed policy")
	}
	if suite.diffieHellman != localKeyExchange.group {
		return selection, 0, E.New("selected IKE rekey DH group does not match local key exchange: ", uint16(suite.diffieHellman), " != ", uint16(localKeyExchange.group))
	}
	if peerKeyExchange == nil || transformID(peerKeyExchange.diffieHellmanGroup) != suite.diffieHellman {
		return selection, 0, E.New("IKE rekey response KE does not match the selected DH group")
	}
	if len(additional) != 0 {
		suite.additionalKeyExchange = additional[0].method
	}
	return ikeRekeyProposalSelection{
		proposal:   selected,
		suite:      suite,
		additional: additional,
	}, binary.BigEndian.Uint64(selected.spi), nil
}

func ikeRekeyProposalMatchesWithoutDH(peerProposals []proposal, currentSuite ikeCryptoSuite) bool {
	localTransforms := rekeyTransformsWithoutDH(buildExactIKERekeyProposal(currentSuite, nil).transforms)
	return slices.ContainsFunc(peerProposals, func(peerProposal proposal) bool {
		if peerProposal.protocolID != protocolIDIKE || !proposalContainsTransformType(peerProposal.transforms, transformTypeDiffieHellman) {
			return false
		}
		_, matched := selectGroupedTransforms(localTransforms, rekeyTransformsWithoutDH(peerProposal.transforms))
		return matched
	})
}

func rekeyTransformsWithoutDH(transforms []transform) []transform {
	return common.Filter(transforms, func(candidate transform) bool {
		return candidate.transformType != transformTypeDiffieHellman
	})
}

func buildInvalidKeyExchangeNotification(group transformID) *notifyPayload {
	return &notifyPayload{
		notificationType: notificationTypeInvalidKEPayload,
		data:             binary.BigEndian.AppendUint16(nil, uint16(group)),
	}
}

type rekeyExchangeSecrets struct {
	nonce       []byte
	keyExchange *ikeDHKeyExchange
}

type rekeyKeySeed struct {
	initiatorNonce    []byte
	responderNonce    []byte
	sharedSecret      []byte
	additionalSecrets [][]byte
}

func (s *rekeyKeySeed) material() []byte {
	return slices.Concat(append([][]byte{s.sharedSecret, s.initiatorNonce, s.responderNonce}, s.additionalSecrets...)...)
}

func newRekeyExchangeSecrets(group transformID, nonce []byte) (*rekeyExchangeSecrets, error) {
	secrets := &rekeyExchangeSecrets{nonce: nonce}
	if group == 0 {
		return secrets, nil
	}
	keyExchange, err := newIKEDHKeyExchange(group)
	if err != nil {
		return nil, err
	}
	secrets.keyExchange = keyExchange
	return secrets, nil
}

func (s *rekeyExchangeSecrets) payloads() []payloadBody {
	payloads := []payloadBody{&noncePayload{nonce: s.nonce}}
	if s.keyExchange != nil {
		payloads = append(payloads, &keyExchangePayload{
			diffieHellmanGroup: uint16(s.keyExchange.group),
			keyExchangeData:    s.keyExchange.encodedPublicKey,
		})
	}
	return payloads
}

func (s *rekeyExchangeSecrets) complete(peerNonce *noncePayload, peerKeyExchange *keyExchangePayload, localIsExchangeInitiator bool) (rekeyKeySeed, error) {
	var keySeed rekeyKeySeed
	if s.keyExchange != nil {
		if peerKeyExchange == nil || transformID(peerKeyExchange.diffieHellmanGroup) != s.keyExchange.group {
			return keySeed, E.New("rekey peer KE does not match the local key exchange")
		}
		sharedSecret, err := s.keyExchange.sharedSecret(peerKeyExchange.keyExchangeData)
		if err != nil {
			return keySeed, E.Cause(err, "compute rekey DH shared secret")
		}
		keySeed.sharedSecret = sharedSecret
	}
	if localIsExchangeInitiator {
		keySeed.initiatorNonce, keySeed.responderNonce = s.nonce, peerNonce.nonce
	} else {
		keySeed.initiatorNonce, keySeed.responderNonce = peerNonce.nonce, s.nonce
	}
	return keySeed, nil
}

func lowerRekeyNonce(left []byte, right []byte) []byte {
	if bytes.Compare(left, right) <= 0 {
		return left
	}
	return right
}

func buildRekeyResponsePayloads(
	selected proposal,
	secrets *rekeyExchangeSecrets,
	initiatorSelectors *trafficSelectorPayload,
	responderSelectors *trafficSelectorPayload,
	additionalLink *notifyPayload,
) []payloadBody {
	response := append([]payloadBody{&securityAssociationPayload{proposals: []proposal{selected}}}, secrets.payloads()...)
	if initiatorSelectors != nil {
		response = append(response, initiatorSelectors, responderSelectors)
	}
	if additionalLink != nil {
		response = append(response, additionalLink)
	}
	return response
}
