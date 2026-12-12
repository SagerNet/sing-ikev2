package ikev2

import (
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

const ikeChannelUnverifiedResendInterval = 200 * time.Millisecond

var errRetransmissionExhausted = E.New("IKEv2 request retransmission limit exceeded")

type ikeRetransmission struct {
	delays   []time.Duration
	attempt  int
	deadline time.Time
}

func newIKERetransmission(delays []time.Duration, now time.Time) ikeRetransmission {
	return ikeRetransmission{
		delays:   delays,
		deadline: now.Add(delays[0]),
	}
}

func (r *ikeRetransmission) restart(now time.Time) {
	r.attempt = 0
	r.deadline = now.Add(r.delays[0])
}

func (r *ikeRetransmission) advance(now time.Time) (due bool, err error) {
	if now.Before(r.deadline) {
		return false, nil
	}
	r.attempt++
	if r.attempt >= len(r.delays) {
		return false, errRetransmissionExhausted
	}
	r.deadline = now.Add(r.delays[r.attempt])
	return true, nil
}

type ikeChannelOptions struct {
	initiatorSPI         uint64
	responderSPI         uint64
	originalInitiator    bool
	keys                 *ikeKeyMaterial
	fragmentation        bool
	path                 ikePath
	retransmissionDelays []time.Duration
	nextLocalMessageID   uint32
	nextRemoteMessageID  uint32
	onWriteError         func(err error)
}

type ikeChannel struct {
	initiatorSPI         uint64
	responderSPI         uint64
	originalInitiator    bool
	keys                 *ikeKeyMaterial
	cipher               *ikeSKCipher
	fragmentation        bool
	path                 ikePath
	retransmissionDelays []time.Duration
	onWriteError         func(err error)
	nextLocalMessageID   uint32
	pending              *ikeChannelRequest
	nextRemoteMessageID  uint32
	lastResponse         *ikeChannelResponse
	requestFragments     ikeReassembly
	responseFragments    ikeReassembly
}

type ikeChannelRequest struct {
	message        ikeProtectedMessage
	fragmentSize   int
	packets        [][]byte
	retransmission ikeRetransmission
}

type ikeChannelResponse struct {
	message            ikeProtectedMessage
	cipher             *ikeSKCipher
	fragmentSize       int
	packets            [][]byte
	unverifiedResentAt time.Time
}

type ikeChannelInboundKind uint8

const (
	ikeChannelInboundNone ikeChannelInboundKind = iota
	ikeChannelInboundRequest
	ikeChannelInboundMalformedRequest
	ikeChannelInboundRetransmittedRequest
	ikeChannelInboundResponse
)

type ikeChannelInbound struct {
	kind          ikeChannelInboundKind
	authenticated bool
	header        ikeHeader
	path          ikePath
	message       *ikeProtectedMessage
	request       *ikeProtectedMessage
	syntaxError   *ikeSyntaxError
	err           error
}

func newIKEChannel(options ikeChannelOptions) (*ikeChannel, error) {
	skCipher, err := newIKESKCipher(options.keys, options.originalInitiator)
	if err != nil {
		return nil, err
	}
	return &ikeChannel{
		initiatorSPI:         options.initiatorSPI,
		responderSPI:         options.responderSPI,
		originalInitiator:    options.originalInitiator,
		keys:                 options.keys,
		cipher:               skCipher,
		fragmentation:        options.fragmentation,
		path:                 options.path,
		retransmissionDelays: options.retransmissionDelays,
		onWriteError:         options.onWriteError,
		nextLocalMessageID:   options.nextLocalMessageID,
		nextRemoteMessageID:  options.nextRemoteMessageID,
	}, nil
}

func (c *ikeChannel) adopt(retransmissionDelays []time.Duration, onWriteError func(err error)) {
	c.retransmissionDelays = retransmissionDelays
	c.onWriteError = onWriteError
}

func (c *ikeChannel) localSPI() uint64 {
	if c.originalInitiator {
		return c.initiatorSPI
	}
	return c.responderSPI
}

func (c *ikeChannel) remoteSPI() uint64 {
	if c.originalInitiator {
		return c.responderSPI
	}
	return c.initiatorSPI
}

func (c *ikeChannel) matches(header ikeHeader) bool {
	return c.initiatorSPI == header.initiatorSPI && c.responderSPI == header.responderSPI
}

func (c *ikeChannel) header(exchange exchangeType, messageID uint32, response bool) ikeHeader {
	var flags uint8
	if c.originalInitiator {
		flags |= ikeFlagInitiator
	}
	if response {
		flags |= ikeFlagResponse
	}
	return ikeHeader{
		initiatorSPI: c.initiatorSPI,
		responderSPI: c.responderSPI,
		exchangeType: exchange,
		flags:        flags,
		messageID:    messageID,
	}
}

func (c *ikeChannel) fragmentSize(path ikePath) int {
	if !c.fragmentation {
		return 0
	}
	return path.traits().fragmentSize
}

func (c *ikeChannel) write(path ikePath, packets [][]byte) {
	err := path.writeIKE(packets)
	if err != nil {
		c.onWriteError(err)
	}
}

func (c *ikeChannel) updateKeys(keys *ikeKeyMaterial) error {
	skCipher, err := newIKESKCipher(keys, c.originalInitiator)
	if err != nil {
		return err
	}
	c.keys = keys
	c.cipher = skCipher
	return nil
}

func (c *ikeChannel) sendRequest(exchange exchangeType, payloads []payloadBody, now time.Time) (*ikeProtectedMessage, error) {
	message, err := c.startRequest(exchange, payloads, now)
	if err != nil {
		return nil, err
	}
	c.write(c.path, c.pending.packets)
	return message, nil
}

func (c *ikeChannel) sendRequestVia(exchange exchangeType, payloads []payloadBody, path ikePath, now time.Time) (*ikeProtectedMessage, error) {
	message, err := c.startRequest(exchange, payloads, now)
	if err != nil {
		return nil, err
	}
	err = c.writeRequest(path)
	if err != nil {
		return nil, err
	}
	return message, nil
}

func (c *ikeChannel) startRequest(exchange exchangeType, payloads []payloadBody, now time.Time) (*ikeProtectedMessage, error) {
	header := c.header(exchange, c.nextLocalMessageID, false)
	firstPayload, payloadData := marshalPayloads(payloads)
	fragmentSize := c.fragmentSize(c.path)
	packets, err := protectIKEMessage(c.cipher, header, firstPayload, payloadData, fragmentSize)
	if err != nil {
		return nil, err
	}
	c.nextLocalMessageID++
	c.pending = &ikeChannelRequest{
		message:        ikeProtectedMessage{header: header, firstPayload: firstPayload, payloadData: payloadData},
		fragmentSize:   fragmentSize,
		packets:        packets,
		retransmission: newIKERetransmission(c.retransmissionDelays, now),
	}
	message := c.pending.message
	return &message, nil
}

func (c *ikeChannel) cancelPending() {
	if c.pending == nil {
		return
	}
	c.nextLocalMessageID = c.pending.message.header.messageID
	c.pending = nil
	c.responseFragments = ikeReassembly{}
}

func (c *ikeChannel) writeRequest(path ikePath) error {
	packets := c.pending.packets
	fragmentSize := c.fragmentSize(path)
	if fragmentSize != c.pending.fragmentSize {
		message := c.pending.message
		var err error
		packets, err = protectIKEMessage(c.cipher, message.header, message.firstPayload, message.payloadData, fragmentSize)
		if err != nil {
			return err
		}
	}
	c.write(path, packets)
	return nil
}

func (c *ikeChannel) retransmitDeadline() (time.Time, bool) {
	if c.pending == nil {
		return time.Time{}, false
	}
	return c.pending.retransmission.deadline, true
}

func (c *ikeChannel) retransmit(now time.Time) error {
	if c.pending == nil {
		return nil
	}
	due, err := c.pending.retransmission.advance(now)
	if err != nil {
		return err
	}
	if due && c.path.traits().datagram {
		c.write(c.path, c.pending.packets)
	}
	return nil
}

func (c *ikeChannel) resendRequest(now time.Time) {
	if c.pending == nil {
		return
	}
	c.pending.retransmission.restart(now)
	c.write(c.path, c.pending.packets)
}

func (c *ikeChannel) rebindPath(path ikePath) error {
	c.path = path
	if c.pending == nil {
		return nil
	}
	fragmentSize := c.fragmentSize(path)
	if fragmentSize == c.pending.fragmentSize {
		return nil
	}
	message := c.pending.message
	packets, err := protectIKEMessage(c.cipher, message.header, message.firstPayload, message.payloadData, fragmentSize)
	if err != nil {
		return err
	}
	c.pending.fragmentSize = fragmentSize
	c.pending.packets = packets
	return nil
}

func (c *ikeChannel) respond(requestHeader ikeHeader, payloads []payloadBody, path ikePath) (*ikeProtectedMessage, error) {
	err := c.prepareResponse(requestHeader, payloads, path)
	if err != nil {
		return nil, err
	}
	c.write(path, c.lastResponse.packets)
	message := c.lastResponse.message
	return &message, nil
}

func (c *ikeChannel) prepareResponse(requestHeader ikeHeader, payloads []payloadBody, path ikePath) error {
	header := c.header(requestHeader.exchangeType, requestHeader.messageID, true)
	firstPayload, payloadData := marshalPayloads(payloads)
	fragmentSize := c.fragmentSize(path)
	packets, err := protectIKEMessage(c.cipher, header, firstPayload, payloadData, fragmentSize)
	if err != nil {
		return err
	}
	c.lastResponse = &ikeChannelResponse{
		message:      ikeProtectedMessage{header: header, firstPayload: firstPayload, payloadData: payloadData},
		cipher:       c.cipher,
		fragmentSize: fragmentSize,
		packets:      packets,
	}
	c.nextRemoteMessageID++
	return nil
}

func (c *ikeChannel) sendFinalRequest(exchange exchangeType, payloads []payloadBody) error {
	messageID := c.nextLocalMessageID
	c.nextLocalMessageID++
	firstPayload, payloadData := marshalPayloads(payloads)
	packets, err := protectIKEMessage(c.cipher, c.header(exchange, messageID, false), firstPayload, payloadData, c.fragmentSize(c.path))
	if err != nil {
		return err
	}
	return writeFinalIKE(c.path, packets)
}

func (c *ikeChannel) receive(packet []byte, header ikeHeader, path ikePath, now time.Time) ikeChannelInbound {
	if header.exchangeType == exchangeTypeIKESAInit || !c.matches(header) || (header.flags&ikeFlagInitiator != 0) == c.originalInitiator {
		return ikeChannelInbound{}
	}
	if header.flags&ikeFlagResponse != 0 {
		return c.receiveResponse(packet, header, path)
	}
	return c.receiveRequest(packet, header, path, now)
}

func (c *ikeChannel) receiveResponse(packet []byte, header ikeHeader, path ikePath) ikeChannelInbound {
	if c.pending == nil || header.messageID != c.pending.message.header.messageID || header.exchangeType != c.pending.message.header.exchangeType {
		return ikeChannelInbound{}
	}
	message, authenticated, err := c.open(packet, header, &c.responseFragments)
	if err != nil || message == nil {
		return ikeChannelInbound{authenticated: authenticated, header: header, path: path, err: err}
	}
	request := c.pending.message
	c.pending = nil
	return ikeChannelInbound{
		kind:          ikeChannelInboundResponse,
		authenticated: true,
		header:        header,
		path:          path,
		message:       message,
		request:       &request,
	}
}

func (c *ikeChannel) receiveRequest(packet []byte, header ikeHeader, path ikePath, now time.Time) ikeChannelInbound {
	if c.lastResponse != nil && header.messageID == c.lastResponse.message.header.messageID {
		return c.receiveRetransmittedRequest(packet, header, path, now)
	}
	if header.messageID != c.nextRemoteMessageID {
		return ikeChannelInbound{}
	}
	message, authenticated, err := c.open(packet, header, &c.requestFragments)
	if err != nil {
		inbound := ikeChannelInbound{authenticated: authenticated, header: header, path: path, err: err}
		if syntaxError, isSyntaxError := E.Cast[*ikeSyntaxError](err); isSyntaxError {
			inbound.kind = ikeChannelInboundMalformedRequest
			inbound.syntaxError = syntaxError
		}
		return inbound
	}
	if message == nil {
		return ikeChannelInbound{authenticated: authenticated, header: header, path: path}
	}
	return ikeChannelInbound{
		kind:          ikeChannelInboundRequest,
		authenticated: true,
		header:        header,
		path:          path,
		message:       message,
	}
}

func (c *ikeChannel) receiveRetransmittedRequest(packet []byte, header ikeHeader, path ikePath, now time.Time) ikeChannelInbound {
	response := c.lastResponse
	envelope, err := openIKEEnvelope(response.cipher, packet, header, c.fragmentation)
	if err != nil {
		return ikeChannelInbound{header: header, path: path, err: err}
	}
	inbound := ikeChannelInbound{
		kind:          ikeChannelInboundRetransmittedRequest,
		authenticated: true,
		header:        header,
		path:          path,
	}
	if envelope.fragmentNumber > 1 {
		return inbound
	}
	if !samePath(path, c.path) {
		if now.Sub(response.unverifiedResentAt) < min(ikeChannelUnverifiedResendInterval, c.retransmissionDelays[0]) {
			return inbound
		}
		response.unverifiedResentAt = now
	}
	packets := response.packets
	fragmentSize := c.fragmentSize(path)
	if fragmentSize != response.fragmentSize {
		message := response.message
		packets, err = protectIKEMessage(response.cipher, message.header, message.firstPayload, message.payloadData, fragmentSize)
		if err != nil {
			inbound.err = err
			return inbound
		}
	}
	c.write(path, packets)
	return inbound
}

func (c *ikeChannel) open(packet []byte, header ikeHeader, reassembly *ikeReassembly) (*ikeProtectedMessage, bool, error) {
	envelope, err := openIKEEnvelope(c.cipher, packet, header, c.fragmentation)
	if err != nil {
		return nil, false, err
	}
	firstPayload, payloadData := envelope.firstPayload, envelope.payloadData
	if envelope.totalFragments != 0 {
		var complete bool
		firstPayload, payloadData, complete, err = reassembly.add(header, envelope)
		if err != nil || !complete {
			return nil, true, err
		}
	}
	header.nextPayload = payloadTypeEncrypted
	message := &ikeProtectedMessage{header: header, firstPayload: firstPayload, payloadData: payloadData}
	message.payloads, err = parsePayloads(firstPayload, payloadData)
	if err != nil {
		return nil, true, &ikeSyntaxError{cause: err}
	}
	return message, true, nil
}
