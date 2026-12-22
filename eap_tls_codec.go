package ikev2

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	eapTLSFlagLengthIncluded uint8 = 0x80
	eapTLSFlagMoreFragments  uint8 = 0x40
	eapTLSFlagStart          uint8 = 0x20
)

const (
	eapTLSFragmentSize         = 1024
	eapTLSMaximumMessageLength = 64 * 1024
)

type eapTLSPacket struct {
	code          eapCode
	identifier    uint8
	flags         uint8
	messageLength uint32
	data          []byte
}

func (p *eapTLSPacket) toEAPPacket() *eapPacket {
	typeData := []byte{p.flags}
	if p.flags&eapTLSFlagLengthIncluded != 0 {
		typeData = binary.BigEndian.AppendUint32(typeData, p.messageLength)
	}
	typeData = append(typeData, p.data...)
	return &eapPacket{
		code:       p.code,
		identifier: p.identifier,
		packetType: eapTypeTLS,
		typeData:   typeData,
	}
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

func (s *eapTLSFragmentSender) next(code eapCode, identifier uint8) *eapPacket {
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
	return packet.toEAPPacket()
}

type eapTLSFragmentReceiver struct {
	buffer []byte
}

func (r *eapTLSFragmentReceiver) accept(packet *eapTLSPacket) (bool, error) {
	if len(r.buffer)+len(packet.data) > eapTLSMaximumMessageLength {
		return false, E.New("EAP-TLS message exceeds limit")
	}
	r.buffer = append(r.buffer, packet.data...)
	return packet.flags&eapTLSFlagMoreFragments == 0, nil
}

func (r *eapTLSFragmentReceiver) take() []byte {
	message := r.buffer
	r.buffer = nil
	return message
}
