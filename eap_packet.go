package ikev2

import (
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	eapHeaderLength          = 4
	eapMaximumIdentityLength = 256
)

type eapCode uint8

const (
	eapCodeRequest  eapCode = 1
	eapCodeResponse eapCode = 2
	eapCodeSuccess  eapCode = 3
	eapCodeFailure  eapCode = 4
)

type eapType uint8

const (
	eapTypeIdentity eapType = 1
	eapTypeNak      eapType = 3
	eapTypeTLS      eapType = 13
	eapTypeMSCHAPv2 eapType = 26
)

type eapPacket struct {
	code       eapCode
	identifier uint8
	packetType eapType
	typeData   []byte
}

func (p *eapPacket) marshalBinary() []byte {
	packetLength := eapHeaderLength
	if p.packetType != 0 {
		packetLength += 1 + len(p.typeData)
	}
	encodedPacket := []byte{byte(p.code), p.identifier}
	encodedPacket = binary.BigEndian.AppendUint16(encodedPacket, uint16(packetLength))
	if p.packetType != 0 {
		encodedPacket = append(encodedPacket, byte(p.packetType))
		encodedPacket = append(encodedPacket, p.typeData...)
	}
	return encodedPacket
}

func parseEAPPacket(packetData []byte) (*eapPacket, error) {
	validationError := validateEAPPacket(packetData)
	if validationError != nil {
		return nil, validationError
	}
	packet := &eapPacket{
		code:       eapCode(packetData[0]),
		identifier: packetData[1],
	}
	if packet.code == eapCodeRequest || packet.code == eapCodeResponse {
		packet.packetType = eapType(packetData[4])
		if packet.packetType == 0 {
			return nil, E.New("EAP request or response has type zero")
		}
		packet.typeData = append([]byte(nil), packetData[5:]...)
	}
	return packet, nil
}
