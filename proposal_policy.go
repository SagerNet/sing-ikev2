package ikev2

import (
	"encoding/binary"
	"slices"
	"strconv"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	defaultAEADEncryption         = "aes256gcm16-aes128gcm16-chacha20poly1305"
	defaultCBCEncryption          = "aes256-aes128-sha256-sha384-sha512"
	defaultPseudorandomFunctions  = "prfsha256-prfsha384-prfsha512"
	defaultKeyExchanges           = "curve25519-ecp256-ecp384-ecp521-modp3072-modp4096-modp2048"
	defaultAdditionalKeyExchanges = "ke1_mlkem768-ke1_mlkem1024"
)

var (
	defaultClassicalIKEProposals = []string{
		defaultAEADEncryption + "-" + defaultPseudorandomFunctions + "-" + defaultKeyExchanges,
		defaultCBCEncryption + "-" + defaultPseudorandomFunctions + "-" + defaultKeyExchanges,
	}
	defaultPostQuantumIKEProposals = []string{
		defaultAEADEncryption + "-" + defaultPseudorandomFunctions + "-" + defaultKeyExchanges + "-" + defaultAdditionalKeyExchanges,
		defaultCBCEncryption + "-" + defaultPseudorandomFunctions + "-" + defaultKeyExchanges + "-" + defaultAdditionalKeyExchanges,
	}
	defaultESPProposals = []string{
		defaultAEADEncryption + "-" + defaultKeyExchanges + "-none",
		defaultCBCEncryption + "-" + defaultKeyExchanges + "-none",
	}
)

type proposalPolicy struct {
	ike []proposal
	esp []proposal
}

func newProposalPolicy(ikeProposals []string, espProposals []string, postQuantum PostQuantumKeyExchangeMode) (*proposalPolicy, error) {
	if len(ikeProposals) > 0 && postQuantum != PostQuantumKeyExchangeDisabled {
		return nil, E.New("post_quantum and ike_proposals are mutually exclusive")
	}
	switch postQuantum {
	case PostQuantumKeyExchangeDisabled:
		if len(ikeProposals) == 0 {
			ikeProposals = defaultClassicalIKEProposals
		}
	case PostQuantumKeyExchangePreferred:
		ikeProposals = slices.Concat(defaultPostQuantumIKEProposals, defaultClassicalIKEProposals)
	case PostQuantumKeyExchangeRequired:
		ikeProposals = defaultPostQuantumIKEProposals
	default:
		return nil, E.New("invalid post-quantum key exchange mode: ", string(postQuantum))
	}
	if len(espProposals) == 0 {
		espProposals = defaultESPProposals
	}
	ike, err := parseProposals(protocolIDIKE, ikeProposals)
	if err != nil {
		return nil, E.Cause(err, "parse IKE proposals")
	}
	esp, err := parseProposals(protocolIDESP, espProposals)
	if err != nil {
		return nil, E.Cause(err, "parse ESP proposals")
	}
	return &proposalPolicy{ike: ike, esp: esp}, nil
}

func parseProposals(protocol protocolID, texts []string) ([]proposal, error) {
	if len(texts) > int(^uint8(0)) {
		return nil, E.New("too many proposals: ", len(texts))
	}
	proposals := make([]proposal, 0, len(texts))
	for _, text := range texts {
		parsed, err := parseProposal(protocol, text)
		if err != nil {
			return nil, E.Cause(err, strconv.Quote(text))
		}
		proposals = append(proposals, parsed)
	}
	return proposals, nil
}

func (p *proposalPolicy) offersAdditionalKeyExchange() bool {
	return slices.ContainsFunc(p.ike, func(candidate proposal) bool {
		return keyExchangeMethodsFromTransforms(candidate.transforms).hasAdditional()
	})
}

func (p *proposalPolicy) ikeOffer(spi uint64) []proposal {
	var encodedSPI []byte
	if spi != 0 {
		encodedSPI = binary.BigEndian.AppendUint64(nil, spi)
	}
	return numberProposals(p.ike, encodedSPI)
}

func (p *proposalPolicy) espOffer(spi uint32) []proposal {
	return numberProposals(p.esp, binary.BigEndian.AppendUint32(nil, spi))
}

func (p *proposalPolicy) initialESPOffer(spi uint32) []proposal {
	var stripped []proposal
	for _, template := range p.esp {
		template.transforms = common.Filter(template.transforms, func(candidate transform) bool {
			return !isKeyExchangeTransformType(candidate.transformType)
		})
		if !slices.ContainsFunc(stripped, func(existing proposal) bool {
			return slices.EqualFunc(existing.transforms, template.transforms, cryptoTransformsEqual)
		}) {
			stripped = append(stripped, template)
		}
	}
	return numberProposals(stripped, binary.BigEndian.AppendUint32(nil, spi))
}

func numberProposals(templates []proposal, spi []byte) []proposal {
	return common.MapIndexed(templates, func(index int, template proposal) proposal {
		return proposal{
			number:     uint8(index + 1),
			protocolID: template.protocolID,
			spi:        spi,
			transforms: template.transforms,
		}
	})
}

func (p *proposalPolicy) selectIKE(offered []proposal, peerKeyExchange transformID, additionalKeyExchange bool, spi uint64) (ikeProposalSelection, error) {
	err := validateProposalNumbers(offered, true)
	if err != nil {
		return ikeProposalSelection{}, err
	}
	peerProposal, transforms, err := selectProposalWithKeyExchange(p.ike, offered, peerKeyExchange, proposalConstraint{noAdditional: !additionalKeyExchange})
	if err != nil {
		return ikeProposalSelection{}, err
	}
	selection := ikeProposalSelection{
		proposal: proposal{number: peerProposal.number, protocolID: protocolIDIKE, transforms: transforms},
		suite:    ikeCryptoSuiteFromTransforms(transforms),
	}
	if spi != 0 {
		selection.proposal.spi = binary.BigEndian.AppendUint64(nil, spi)
	}
	if len(peerProposal.spi) != 0 {
		selection.peerSPI = binary.BigEndian.Uint64(peerProposal.spi)
	}
	return selection, nil
}

func (p *proposalPolicy) selectESP(offered []proposal, peerKeyExchange transformID, spi uint32) (childProposalSelection, error) {
	err := validateProposalNumbers(offered, true)
	if err != nil {
		return childProposalSelection{}, err
	}
	peerProposal, transforms, err := selectProposalWithKeyExchange(p.esp, offered, peerKeyExchange, proposalConstraint{})
	if err != nil {
		return childProposalSelection{}, err
	}
	return newChildProposalSelection(peerProposal, transforms, spi)
}

func (p *proposalPolicy) selectInitialESP(offered []proposal, spi uint32) (childProposalSelection, error) {
	err := validateProposalNumbers(offered, true)
	if err != nil {
		return childProposalSelection{}, err
	}
	peerProposal, transforms, found := selectProposal(p.esp, offered, proposalConstraint{skipKeyExchange: true})
	if !found {
		return childProposalSelection{}, E.New("no acceptable proposal, received: ", formatProposals(offered))
	}
	return newChildProposalSelection(peerProposal, transforms, spi)
}

func newChildProposalSelection(peerProposal proposal, transforms []transform, spi uint32) (childProposalSelection, error) {
	peerSPI := binary.BigEndian.Uint32(peerProposal.spi)
	if peerSPI == 0 {
		return childProposalSelection{}, E.New("selected ESP proposal has a zero SPI")
	}
	return childProposalSelection{
		proposal: proposal{
			number:     peerProposal.number,
			protocolID: protocolIDESP,
			spi:        binary.BigEndian.AppendUint32(nil, spi),
			transforms: transforms,
		},
		peerSPI: peerSPI,
		suite:   childCryptoSuiteFromTransforms(transforms),
	}, nil
}

func offeredKeyExchange(offered []proposal, preferred transformID) transformID {
	if preferred != transformIDKeyExchangeNone && offersKeyExchange(offered, preferred) {
		return preferred
	}
	primary := transformsOfType(offered[0].transforms, transformTypeDiffieHellman)
	if len(primary) == 0 {
		return transformIDKeyExchangeNone
	}
	return primary[0].id
}

func offersKeyExchange(offered []proposal, method transformID) bool {
	return method != transformIDKeyExchangeNone && slices.ContainsFunc(offered, func(candidate proposal) bool {
		return proposalHasTransform(candidate.transforms, transformTypeDiffieHellman, method)
	})
}
