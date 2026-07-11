package ikev2

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	eapMSCHAPv2ChallengeLength     = 16
	eapMSCHAPv2ResponseLength      = 49
	eapMSCHAPv2NTResponseLength    = 24
	eapMSCHAPv2AuthenticatorLength = 20
)

type eapMSCHAPv2Opcode uint8

const (
	eapMSCHAPv2OpcodeChallenge eapMSCHAPv2Opcode = 1
	eapMSCHAPv2OpcodeResponse  eapMSCHAPv2Opcode = 2
	eapMSCHAPv2OpcodeSuccess   eapMSCHAPv2Opcode = 3
	eapMSCHAPv2OpcodeFailure   eapMSCHAPv2Opcode = 4
)

type eapMSCHAPv2Body interface {
	mschapv2Opcode() eapMSCHAPv2Opcode
}

type eapMSCHAPv2Challenge struct {
	challenge [eapMSCHAPv2ChallengeLength]byte
	name      []byte
}

type eapMSCHAPv2Response struct {
	peerChallenge [eapMSCHAPv2ChallengeLength]byte
	ntResponse    [eapMSCHAPv2NTResponseLength]byte
	name          []byte
}

type eapMSCHAPv2SuccessRequest struct {
	authenticatorResponse [eapMSCHAPv2AuthenticatorLength]byte
	message               []byte
}

type eapMSCHAPv2FailureRequest struct {
	message []byte
}

type eapMSCHAPv2Acknowledgement struct {
	result eapMSCHAPv2Opcode
}

type eapMSCHAPv2Packet struct {
	code               eapCode
	identifier         uint8
	mschapv2Identifier uint8
	body               eapMSCHAPv2Body
}

func (*eapMSCHAPv2Challenge) mschapv2Opcode() eapMSCHAPv2Opcode {
	return eapMSCHAPv2OpcodeChallenge
}

func (*eapMSCHAPv2Response) mschapv2Opcode() eapMSCHAPv2Opcode {
	return eapMSCHAPv2OpcodeResponse
}

func (*eapMSCHAPv2SuccessRequest) mschapv2Opcode() eapMSCHAPv2Opcode {
	return eapMSCHAPv2OpcodeSuccess
}

func (*eapMSCHAPv2FailureRequest) mschapv2Opcode() eapMSCHAPv2Opcode {
	return eapMSCHAPv2OpcodeFailure
}

func (a *eapMSCHAPv2Acknowledgement) mschapv2Opcode() eapMSCHAPv2Opcode {
	return a.result
}

func (p *eapMSCHAPv2Packet) marshalBinary() []byte {
	var bodyData []byte
	switch body := p.body.(type) {
	case *eapMSCHAPv2Challenge:
		bodyData = append([]byte{eapMSCHAPv2ChallengeLength}, body.challenge[:]...)
		bodyData = append(bodyData, body.name...)
	case *eapMSCHAPv2Response:
		bodyData = append([]byte{eapMSCHAPv2ResponseLength}, body.peerChallenge[:]...)
		bodyData = append(bodyData, make([]byte, 8)...)
		bodyData = append(bodyData, body.ntResponse[:]...)
		bodyData = append(bodyData, 0)
		bodyData = append(bodyData, body.name...)
	case *eapMSCHAPv2SuccessRequest:
		bodyData = append([]byte("S="), bytes.ToUpper([]byte(hex.EncodeToString(body.authenticatorResponse[:])))...)
		if body.message != nil {
			bodyData = append(bodyData, " M="...)
			bodyData = append(bodyData, body.message...)
		}
	case *eapMSCHAPv2FailureRequest:
		bodyData = body.message
	}
	typeData := []byte{byte(p.body.mschapv2Opcode())}
	if bodyData != nil {
		typeData = append(typeData, p.mschapv2Identifier)
		typeData = binary.BigEndian.AppendUint16(typeData, uint16(4+len(bodyData)))
		typeData = append(typeData, bodyData...)
	}
	return (&eapPacket{
		code:       p.code,
		identifier: p.identifier,
		packetType: eapTypeMSCHAPv2,
		typeData:   typeData,
	}).marshalBinary()
}

func parseEAPMSCHAPv2Packet(packetData []byte) (*eapMSCHAPv2Packet, error) {
	eapValue, parseError := parseEAPPacket(packetData)
	if parseError != nil {
		return nil, E.Cause(parseError, "parse EAP-MSCHAPv2 envelope")
	}
	if eapValue.code != eapCodeRequest && eapValue.code != eapCodeResponse {
		return nil, E.New("EAP-MSCHAPv2 packet has a terminal EAP code: ", uint8(eapValue.code))
	}
	if eapValue.packetType != eapTypeMSCHAPv2 {
		return nil, E.New("unexpected EAP type for MSCHAPv2: ", uint8(eapValue.packetType))
	}
	if len(eapValue.typeData) == 0 {
		return nil, E.New("EAP-MSCHAPv2 packet has no opcode")
	}
	opcode := eapMSCHAPv2Opcode(eapValue.typeData[0])
	packet := &eapMSCHAPv2Packet{
		code:       eapValue.code,
		identifier: eapValue.identifier,
	}
	if len(eapValue.typeData) == 1 {
		if eapValue.code != eapCodeResponse || (opcode != eapMSCHAPv2OpcodeSuccess && opcode != eapMSCHAPv2OpcodeFailure) {
			return nil, E.New("invalid short EAP-MSCHAPv2 packet")
		}
		packet.body = &eapMSCHAPv2Acknowledgement{result: opcode}
		return packet, nil
	}
	if len(eapValue.typeData) < 4 {
		return nil, E.New("truncated EAP-MSCHAPv2 header")
	}
	packet.mschapv2Identifier = eapValue.typeData[1]
	declaredLength := int(binary.BigEndian.Uint16(eapValue.typeData[2:4]))
	if declaredLength != len(eapValue.typeData) {
		return nil, E.New("EAP-MSCHAPv2 length mismatch: declared ", declaredLength, ", actual ", len(eapValue.typeData))
	}
	bodyData := eapValue.typeData[4:]
	body, parseError := parseEAPMSCHAPv2Body(eapValue.code, opcode, bodyData)
	if parseError != nil {
		return nil, parseError
	}
	packet.body = body
	return packet, nil
}

func parseEAPMSCHAPv2Body(code eapCode, opcode eapMSCHAPv2Opcode, bodyData []byte) (eapMSCHAPv2Body, error) {
	switch opcode {
	case eapMSCHAPv2OpcodeChallenge:
		if code != eapCodeRequest || len(bodyData) < 1+eapMSCHAPv2ChallengeLength || bodyData[0] != eapMSCHAPv2ChallengeLength {
			return nil, E.New("invalid EAP-MSCHAPv2 challenge")
		}
		body := &eapMSCHAPv2Challenge{}
		copy(body.challenge[:], bodyData[1:17])
		return body, nil
	case eapMSCHAPv2OpcodeResponse:
		if code != eapCodeResponse || len(bodyData) < 50 || bodyData[0] != eapMSCHAPv2ResponseLength {
			return nil, E.New("invalid EAP-MSCHAPv2 response")
		}
		if len(bodyData)-50 > 256 {
			return nil, E.New("EAP-MSCHAPv2 response name is too large: ", len(bodyData)-50)
		}
		if !common.All(bodyData[17:25], func(it byte) bool { return it == 0 }) || bodyData[49] != 0 {
			return nil, E.New("EAP-MSCHAPv2 response reserved fields are non-zero")
		}
		body := &eapMSCHAPv2Response{name: append([]byte(nil), bodyData[50:]...)}
		copy(body.peerChallenge[:], bodyData[1:17])
		copy(body.ntResponse[:], bodyData[25:49])
		return body, nil
	case eapMSCHAPv2OpcodeSuccess:
		if code != eapCodeRequest {
			return nil, E.New("EAP-MSCHAPv2 success is not a request")
		}
		return parseEAPMSCHAPv2Success(bodyData)
	case eapMSCHAPv2OpcodeFailure:
		if code != eapCodeRequest {
			return nil, E.New("EAP-MSCHAPv2 failure is not a request")
		}
		return &eapMSCHAPv2FailureRequest{message: append([]byte(nil), bodyData...)}, nil
	default:
		return nil, E.New("unsupported EAP-MSCHAPv2 opcode: ", uint8(opcode))
	}
}

func parseEAPMSCHAPv2Success(message []byte) (*eapMSCHAPv2SuccessRequest, error) {
	if len(message) < 42 || message[0] != 'S' || message[1] != '=' {
		return nil, E.New("invalid EAP-MSCHAPv2 success message")
	}
	success := &eapMSCHAPv2SuccessRequest{}
	_, err := hex.Decode(success.authenticatorResponse[:], message[2:42])
	if err != nil {
		return nil, E.Cause(err, "decode EAP-MSCHAPv2 authenticator response")
	}
	return success, nil
}
