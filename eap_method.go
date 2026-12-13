package ikev2

import (
	"encoding/binary"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing/common"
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
	eapTypeIdentity     eapType = 1
	eapTypeNotification eapType = 2
	eapTypeNak          eapType = 3
	eapTypeTLS          eapType = 13
	eapTypeMSCHAPv2     eapType = 26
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
	if len(packetData) < eapHeaderLength {
		return nil, E.New("truncated EAP packet")
	}
	declaredLength := int(binary.BigEndian.Uint16(packetData[2:4]))
	if declaredLength != len(packetData) {
		return nil, E.New("EAP packet length mismatch: declared ", declaredLength, ", actual ", len(packetData))
	}
	code := eapCode(packetData[0])
	switch code {
	case eapCodeRequest, eapCodeResponse:
		if len(packetData) < 5 {
			return nil, E.New("EAP request/response has no type")
		}
		packetType := eapType(packetData[4])
		if packetType == 0 {
			return nil, E.New("EAP request or response has type zero")
		}
		return &eapPacket{
			code:       code,
			identifier: packetData[1],
			packetType: packetType,
			typeData:   append([]byte(nil), packetData[5:]...),
		}, nil
	case eapCodeSuccess, eapCodeFailure:
		if len(packetData) != eapHeaderLength {
			return nil, E.New("EAP success/failure has trailing data")
		}
		return &eapPacket{
			code:       code,
			identifier: packetData[1],
		}, nil
	case 0:
		return nil, E.New("zero EAP code")
	default:
		return nil, E.New("unsupported EAP code: ", packetData[0])
	}
}

func closeEAPMethod(method any) {
	if closer, isCloser := method.(io.Closer); isCloser {
		_ = closer.Close()
	}
}

type eapServerOutcome uint8

const (
	eapServerOutcomeContinue eapServerOutcome = iota + 1
	eapServerOutcomeAuthenticated
	eapServerOutcomeRejected
)

type eapServerResult struct {
	packet  *eapPacket
	outcome eapServerOutcome
}

type eapServerMethod interface {
	start(identifier uint8) (eapServerResult, error)
	process(response *eapPacket) (eapServerResult, error)
	reject() (eapServerResult, error)
	masterSessionKey() []byte
	authenticatedIdentity() (identity, username string)
}

type eapServerMethodConstructor struct {
	methodType eapType
	newMethod  func() (eapServerMethod, error)
}

type eapServerState uint8

const (
	eapServerStateExpectIdentity eapServerState = iota
	eapServerStateMethodStarted
	eapServerStateMethod
	eapServerStateFinished
)

type eapServer struct {
	constructors []eapServerMethodConstructor
	tried        []eapType
	state        eapServerState
	identifier   uint8
	method       eapServerMethod
}

func (s *eapServer) process(response *eapPacket) (eapServerResult, error) {
	if s.state == eapServerStateFinished {
		return eapServerResult{}, E.New("EAP exchange is finished")
	}
	if response.code != eapCodeResponse {
		return eapServerResult{}, E.New("EAP server received a non-response EAP packet")
	}
	switch s.state {
	case eapServerStateExpectIdentity:
		if response.identifier != s.identifier {
			return eapServerResult{}, E.New("unexpected EAP response identifier: ", response.identifier)
		}
		if response.packetType != eapTypeIdentity {
			return eapServerResult{}, E.New("expected EAP identity response, got type ", uint8(response.packetType))
		}
		if len(response.typeData) > eapMaximumIdentityLength {
			return eapServerResult{}, E.New("EAP identity response exceeds limit")
		}
		return s.startMethod(s.constructors[0])
	case eapServerStateMethodStarted:
		if response.packetType == eapTypeNak {
			if response.identifier != s.identifier {
				return eapServerResult{}, E.New("unexpected EAP response identifier: ", response.identifier)
			}
			return s.processNak(response.typeData)
		}
		s.state = eapServerStateMethod
	}
	result, err := s.method.process(response)
	if err != nil {
		return eapServerResult{}, err
	}
	if result.outcome != eapServerOutcomeContinue {
		s.state = eapServerStateFinished
	}
	return result, nil
}

func (s *eapServer) processNak(desiredTypes []byte) (eapServerResult, error) {
	for _, desiredType := range desiredTypes {
		if slices.Contains(s.tried, eapType(desiredType)) {
			continue
		}
		index := slices.IndexFunc(s.constructors, func(constructor eapServerMethodConstructor) bool {
			return constructor.methodType == eapType(desiredType)
		})
		if index == -1 {
			continue
		}
		closeEAPMethod(s.method)
		return s.startMethod(s.constructors[index])
	}
	closeEAPMethod(s.method)
	s.method = nil
	formattedTypes := strings.Join(common.Map(desiredTypes, func(value byte) string {
		return strconv.Itoa(int(value))
	}), ", ")
	return eapServerResult{}, E.New("EAP peer refused all configured methods, desired types: [", formattedTypes, "]")
}

func (s *eapServer) startMethod(constructor eapServerMethodConstructor) (eapServerResult, error) {
	method, err := constructor.newMethod()
	if err != nil {
		return eapServerResult{}, err
	}
	s.tried = append(s.tried, constructor.methodType)
	s.identifier++
	result, err := method.start(s.identifier)
	if err != nil {
		closeEAPMethod(method)
		return eapServerResult{}, err
	}
	s.method = method
	s.state = eapServerStateMethodStarted
	return result, nil
}

func (s *eapServer) reject() eapServerResult {
	s.state = eapServerStateFinished
	if s.method != nil {
		result, err := s.method.reject()
		if err == nil {
			if result.outcome == eapServerOutcomeContinue {
				s.state = eapServerStateMethod
			}
			return result
		}
	}
	return eapServerResult{
		packet:  &eapPacket{code: eapCodeFailure, identifier: s.identifier},
		outcome: eapServerOutcomeRejected,
	}
}

type eapClientMethod interface {
	process(request *eapPacket) (*eapPacket, bool, error)
	masterSessionKey() []byte
}

type eapClient struct {
	identity   []byte
	methodType eapType
	method     eapClientMethod
	started    bool
}

func (c *eapClient) process(request *eapPacket) (*eapPacket, bool, error) {
	switch request.code {
	case eapCodeFailure:
		return nil, false, ErrClientAuthenticationFailed
	case eapCodeSuccess:
		return c.method.process(request)
	case eapCodeRequest:
	default:
		return nil, false, E.New("EAP client received a response EAP packet")
	}
	switch request.packetType {
	case eapTypeIdentity:
		return &eapPacket{code: eapCodeResponse, identifier: request.identifier, packetType: eapTypeIdentity, typeData: c.identity}, false, nil
	case eapTypeNotification:
		return &eapPacket{code: eapCodeResponse, identifier: request.identifier, packetType: eapTypeNotification}, false, nil
	case c.methodType:
		c.started = true
		return c.method.process(request)
	}
	if c.started {
		return nil, false, E.New("EAP server switched from type ", uint8(c.methodType), " to ", uint8(request.packetType))
	}
	return &eapPacket{code: eapCodeResponse, identifier: request.identifier, packetType: eapTypeNak, typeData: []byte{byte(c.methodType)}}, false, nil
}
