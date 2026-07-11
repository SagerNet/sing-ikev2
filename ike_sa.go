package ikev2

import (
	"encoding/binary"
	"math"
	"slices"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	ikeEncryptedHeaderLength         = ikeHeaderLength + 4
	ikeEncryptedFragmentHeaderLength = ikeHeaderLength + 8
	ikeFragmentCountLimit            = 255
	ikeFragmentMessageSizeLimit      = 64 * 1024
)

type ikeSA struct {
	initiatorSPI        uint64
	responderSPI        uint64
	localIsInitiator    bool
	keys                *ikeKeyMaterial
	cipher              *ikeSKCipher
	fragmentation       bool
	requestFragments    ikeReassembly
	responseFragments   ikeReassembly
	nextLocalMessageID  uint32
	pending             *ikeLocalRequest
	nextRemoteMessageID uint32
	lastResponse        *ikeCachedResponse
	softLifetime        time.Time
	hardLifetime        time.Time
	retireAt            time.Time
}

type ikeLocalRequest struct {
	messageID    uint32
	exchange     exchangeType
	packets      [][]byte
	attempt      int
	retransmitAt time.Time
}

type ikeCachedResponse struct {
	messageID        uint32
	packets          [][]byte
	requestCipher    *ikeSKCipher
	unverifiedSentAt time.Time
}

type ikeEnvelope struct {
	firstPayload   payloadType
	fragmentNumber uint16
	totalFragments uint16
	payloadData    []byte
}

type ikeProtectedMessage struct {
	header       ikeHeader
	firstPayload payloadType
	payloadData  []byte
	payloads     []payloadBody
}

type ikeSyntaxError struct {
	cause error
}

func (e *ikeSyntaxError) Error() string {
	return E.Cause(e.cause, "parse IKE encrypted payloads").Error()
}

func (e *ikeSyntaxError) Unwrap() error {
	return e.cause
}

type ikeReassembly struct {
	messageID    uint32
	exchangeType exchangeType
	flags        uint8
	total        uint16
	firstPayload payloadType
	fragments    [][]byte
	received     int
	size         int
}

func newIKESA(initiatorSPI uint64, responderSPI uint64, localIsInitiator bool, keys *ikeKeyMaterial, fragmentation bool) (*ikeSA, error) {
	skCipher, err := newIKESKCipher(keys, localIsInitiator)
	if err != nil {
		return nil, err
	}
	return &ikeSA{
		initiatorSPI:     initiatorSPI,
		responderSPI:     responderSPI,
		localIsInitiator: localIsInitiator,
		keys:             keys,
		cipher:           skCipher,
		fragmentation:    fragmentation,
	}, nil
}

func (sa *ikeSA) localSPI() uint64 {
	if sa.localIsInitiator {
		return sa.initiatorSPI
	}
	return sa.responderSPI
}

func (sa *ikeSA) header(exchange exchangeType, messageID uint32, response bool) ikeHeader {
	var flags uint8
	if sa.localIsInitiator {
		flags |= ikeFlagInitiator
	}
	if response {
		flags |= ikeFlagResponse
	}
	return ikeHeader{
		initiatorSPI: sa.initiatorSPI,
		responderSPI: sa.responderSPI,
		exchangeType: exchange,
		flags:        flags,
		messageID:    messageID,
	}
}

func (sa *ikeSA) matches(header ikeHeader) bool {
	return sa.initiatorSPI == header.initiatorSPI && sa.responderSPI == header.responderSPI
}

func (sa *ikeSA) protect(header ikeHeader, payloads []payloadBody, fragmentSize int) ([][]byte, payloadType, []byte, error) {
	firstPayload, payloadData := marshalPayloads(payloads)
	skCipher := sa.cipher
	unfragmentedLength := skCipher.envelopeLength(ikeEncryptedHeaderLength, len(payloadData))
	if !sa.fragmentation || fragmentSize == 0 || unfragmentedLength <= fragmentSize {
		if unfragmentedLength-ikeHeaderLength > math.MaxUint16 {
			return nil, payloadTypeNone, nil, E.New("IKE encrypted payload exceeds maximum length: ", unfragmentedLength-ikeHeaderLength)
		}
		packet := make([]byte, unfragmentedLength)
		header.nextPayload = payloadTypeEncrypted
		header.length = uint32(unfragmentedLength)
		putIKEHeader(packet, header)
		packet[ikeHeaderLength] = byte(firstPayload)
		binary.BigEndian.PutUint16(packet[ikeHeaderLength+2:], uint16(unfragmentedLength-ikeHeaderLength))
		skCipher.seal(packet, ikeEncryptedHeaderLength, payloadData)
		return [][]byte{packet}, firstPayload, payloadData, nil
	}
	capacity := fragmentSize - ikeEncryptedFragmentHeaderLength - skCipher.ivLength - skCipher.icvLength
	capacity -= capacity % skCipher.alignment
	chunkLength := capacity - 1
	total := (len(payloadData) + chunkLength - 1) / chunkLength
	if total > ikeFragmentCountLimit {
		return nil, payloadTypeNone, nil, E.New("IKE message needs too many fragments: ", total)
	}
	packets := make([][]byte, total)
	header.nextPayload = payloadTypeEncryptedFragment
	for fragmentIndex := range total {
		chunk := payloadData[fragmentIndex*chunkLength : min((fragmentIndex+1)*chunkLength, len(payloadData))]
		packet := make([]byte, skCipher.envelopeLength(ikeEncryptedFragmentHeaderLength, len(chunk)))
		header.length = uint32(len(packet))
		putIKEHeader(packet, header)
		if fragmentIndex == 0 {
			packet[ikeHeaderLength] = byte(firstPayload)
		}
		binary.BigEndian.PutUint16(packet[ikeHeaderLength+2:], uint16(len(packet)-ikeHeaderLength))
		binary.BigEndian.PutUint16(packet[ikeHeaderLength+4:], uint16(fragmentIndex+1))
		binary.BigEndian.PutUint16(packet[ikeHeaderLength+6:], uint16(total))
		skCipher.seal(packet, ikeEncryptedFragmentHeaderLength, chunk)
		packets[fragmentIndex] = packet
	}
	return packets, firstPayload, payloadData, nil
}

func (sa *ikeSA) openEnvelope(packet []byte, header ikeHeader, skCipher *ikeSKCipher) (ikeEnvelope, error) {
	var envelope ikeEnvelope
	if len(packet) < ikeEncryptedHeaderLength || int(binary.BigEndian.Uint16(packet[ikeHeaderLength+2:])) != len(packet)-ikeHeaderLength {
		return envelope, E.New("invalid IKE encrypted payload length")
	}
	envelope.firstPayload = payloadType(packet[ikeHeaderLength])
	prefixLength := ikeEncryptedHeaderLength
	switch header.nextPayload {
	case payloadTypeEncrypted:
	case payloadTypeEncryptedFragment:
		if !sa.fragmentation {
			return envelope, E.New("received IKE fragment without negotiated fragmentation")
		}
		if len(packet) < ikeEncryptedFragmentHeaderLength {
			return envelope, E.New("truncated IKE fragment")
		}
		envelope.fragmentNumber = binary.BigEndian.Uint16(packet[ikeHeaderLength+4:])
		envelope.totalFragments = binary.BigEndian.Uint16(packet[ikeHeaderLength+6:])
		if envelope.fragmentNumber == 0 || envelope.fragmentNumber > envelope.totalFragments ||
			envelope.totalFragments > ikeFragmentCountLimit ||
			(envelope.fragmentNumber == 1) != (envelope.firstPayload != payloadTypeNone) {
			return envelope, E.New("invalid IKE fragment numbering: ", envelope.fragmentNumber, "/", envelope.totalFragments)
		}
		prefixLength = ikeEncryptedFragmentHeaderLength
	default:
		return envelope, E.New("IKE message is not protected")
	}
	payloadData, err := skCipher.open(packet, prefixLength)
	if err != nil {
		return envelope, err
	}
	envelope.payloadData = payloadData
	return envelope, nil
}

func (sa *ikeSA) open(packet []byte, header ikeHeader) (*ikeProtectedMessage, error) {
	envelope, err := sa.openEnvelope(packet, header, sa.cipher)
	if err != nil {
		return nil, err
	}
	response := header.flags&ikeFlagResponse != 0
	firstPayload, payloadData := envelope.firstPayload, envelope.payloadData
	if envelope.totalFragments != 0 {
		reassembly := &sa.requestFragments
		if response {
			reassembly = &sa.responseFragments
		}
		var complete bool
		firstPayload, payloadData, complete, err = reassembly.add(header, envelope)
		if err != nil || !complete {
			return nil, err
		}
	}
	payloads, err := parsePayloads(firstPayload, payloadData, response)
	if err != nil {
		return nil, &ikeSyntaxError{cause: err}
	}
	header.nextPayload = payloadTypeEncrypted
	return &ikeProtectedMessage{
		header:       header,
		firstPayload: firstPayload,
		payloadData:  payloadData,
		payloads:     payloads,
	}, nil
}

func (r *ikeReassembly) add(header ikeHeader, envelope ikeEnvelope) (payloadType, []byte, bool, error) {
	if r.fragments == nil || header.messageID != r.messageID || header.exchangeType != r.exchangeType || header.flags != r.flags || envelope.totalFragments > r.total {
		*r = ikeReassembly{
			messageID:    header.messageID,
			exchangeType: header.exchangeType,
			flags:        header.flags,
			total:        envelope.totalFragments,
			fragments:    make([][]byte, envelope.totalFragments),
		}
	} else if envelope.totalFragments < r.total {
		return payloadTypeNone, nil, false, nil
	}
	fragmentIndex := int(envelope.fragmentNumber - 1)
	if r.fragments[fragmentIndex] != nil {
		return payloadTypeNone, nil, false, nil
	}
	r.size += len(envelope.payloadData)
	if r.size > ikeFragmentMessageSizeLimit {
		*r = ikeReassembly{}
		return payloadTypeNone, nil, false, E.New("reassembled IKE message exceeds size limit")
	}
	r.fragments[fragmentIndex] = envelope.payloadData
	if fragmentIndex == 0 {
		r.firstPayload = envelope.firstPayload
	}
	r.received++
	if r.received < int(r.total) {
		return payloadTypeNone, nil, false, nil
	}
	firstPayload := r.firstPayload
	payloadData := slices.Concat(r.fragments...)
	*r = ikeReassembly{}
	return firstPayload, payloadData, true, nil
}
