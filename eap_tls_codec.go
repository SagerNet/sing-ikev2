package ikev2

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	eapTLSFlagLengthIncluded uint8 = 0x80
	eapTLSFlagMoreFragments  uint8 = 0x40
	eapTLSFlagStart          uint8 = 0x20
	eapTLSFlagReservedMask   uint8 = 0x1f
)

const (
	eapTLSFragmentSize         = 1024
	eapTLSMaximumMessageLength = 64 * 1024
	eapTLSMaximumMessageCount  = 64
)

type eapTLSPacket struct {
	code          eapCode
	identifier    uint8
	flags         uint8
	messageLength uint32
	data          []byte
}

func (p *eapTLSPacket) marshalBinary() []byte {
	typeData := []byte{p.flags}
	if p.flags&eapTLSFlagLengthIncluded != 0 {
		typeData = binary.BigEndian.AppendUint32(typeData, p.messageLength)
	}
	typeData = append(typeData, p.data...)
	packet := &eapPacket{
		code:       p.code,
		identifier: p.identifier,
		packetType: eapTypeTLS,
		typeData:   typeData,
	}
	return packet.marshalBinary()
}

func parseEAPTLSPacket(packet *eapPacket) (*eapTLSPacket, error) {
	if packet.packetType != eapTypeTLS {
		return nil, E.New("expected EAP-TLS packet, got type ", uint8(packet.packetType))
	}
	if len(packet.typeData) < 1 {
		return nil, E.New("truncated EAP-TLS packet")
	}
	tlsPacket := &eapTLSPacket{
		code:       packet.code,
		identifier: packet.identifier,
		flags:      packet.typeData[0],
	}
	if tlsPacket.flags&eapTLSFlagReservedMask != 0 {
		return nil, E.New("EAP-TLS packet sets reserved flags: ", tlsPacket.flags)
	}
	payload := packet.typeData[1:]
	if tlsPacket.flags&eapTLSFlagLengthIncluded != 0 {
		if len(payload) < 4 {
			return nil, E.New("truncated EAP-TLS message length")
		}
		tlsPacket.messageLength = binary.BigEndian.Uint32(payload[:4])
		payload = payload[4:]
	}
	tlsPacket.data = payload
	return tlsPacket, nil
}

func (p *eapTLSPacket) isAcknowledgement() bool {
	return p.flags == 0 && len(p.data) == 0
}

type eapTLSFragmentSender struct {
	pending    []byte
	total      int
	fragmented bool
	started    bool
}

func (s *eapTLSFragmentSender) reset(message []byte) {
	s.pending = message
	s.total = len(message)
	s.fragmented = len(message) > eapTLSFragmentSize
	s.started = false
}

func (s *eapTLSFragmentSender) hasPending() bool {
	return len(s.pending) > 0
}

func (s *eapTLSFragmentSender) next(code eapCode, identifier uint8) ([]byte, error) {
	if len(s.pending) == 0 {
		return nil, E.New("EAP-TLS fragment sender has no pending message")
	}
	packet := &eapTLSPacket{code: code, identifier: identifier}
	fragment := s.pending
	if len(fragment) > eapTLSFragmentSize {
		fragment = fragment[:eapTLSFragmentSize]
		packet.flags |= eapTLSFlagMoreFragments
	}
	if s.fragmented && !s.started {
		packet.flags |= eapTLSFlagLengthIncluded
		packet.messageLength = uint32(s.total)
	}
	packet.data = fragment
	s.started = true
	s.pending = s.pending[len(fragment):]
	return packet.marshalBinary(), nil
}

type eapTLSFragmentReceiver struct {
	buffer         []byte
	expectedLength uint32
	receiving      bool
}

func (r *eapTLSFragmentReceiver) accept(packet *eapTLSPacket) (bool, error) {
	if packet.flags&eapTLSFlagLengthIncluded != 0 {
		if r.receiving {
			return false, E.New("EAP-TLS continuation fragment declares a message length")
		}
		if packet.messageLength > eapTLSMaximumMessageLength {
			return false, E.New("EAP-TLS message length exceeds limit: ", packet.messageLength)
		}
		if uint32(len(packet.data)) > packet.messageLength {
			return false, E.New("EAP-TLS fragment exceeds the declared message length")
		}
		r.expectedLength = packet.messageLength
	}
	if len(r.buffer)+len(packet.data) > eapTLSMaximumMessageLength {
		return false, E.New("EAP-TLS message exceeds limit")
	}
	r.buffer = append(r.buffer, packet.data...)
	if packet.flags&eapTLSFlagMoreFragments != 0 {
		r.receiving = true
		return false, nil
	}
	if r.expectedLength != 0 && uint32(len(r.buffer)) != r.expectedLength {
		return false, E.New("EAP-TLS message length mismatch: ", len(r.buffer), " != ", r.expectedLength)
	}
	return true, nil
}

func (r *eapTLSFragmentReceiver) take() []byte {
	message := r.buffer
	r.buffer = nil
	r.expectedLength = 0
	r.receiving = false
	return message
}
