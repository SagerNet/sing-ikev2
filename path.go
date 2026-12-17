package ikev2

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

const (
	ikeTCPLengthSize      = 2
	nonESPMarkerLength    = 4
	natKeepaliveLength    = 1
	natKeepaliveByte      = 0xff
	outerMTU              = 1500
	ikeMinimumPathMTU     = 1280
	tcpWriteTimeout       = 10 * time.Second
	tcpFinalWriteTimeout  = 2 * time.Second
	tcpStreamPrefixLength = 6
)

var ikeTCPStreamPrefix = []byte("IKETCP")

type ikePath interface {
	ref() pathRef
	traits() pathTraits
	writeIKE(packets [][]byte) error
	writeESP(buffers []*buf.Buffer) error
}

func writeFinalIKE(path ikePath, packets [][]byte) error {
	if tcp, isTCP := path.(*tcpPath); isTCP {
		return tcp.writeFinalIKE(packets)
	}
	return path.writeIKE(packets)
}

func writePathKeepalive(path ikePath) error {
	switch p := path.(type) {
	case *clientUDPPath:
		return p.writeKeepalive()
	case *serverUDPPath:
		return p.writeKeepalive()
	default:
		return nil
	}
}

func retainPath(path ikePath) {
	if tcp, isTCP := path.(*tcpPath); isTCP {
		tcp.retain()
	}
}

func releasePath(path ikePath) {
	if tcp, isTCP := path.(*tcpPath); isTCP {
		tcp.release()
	}
}

type pathTraits struct {
	transport    Transport
	datagram     bool
	encapsulated bool
	fragmentSize int
	overhead     int
	local        netip.AddrPort
	peer         netip.AddrPort
}

type pathRef struct {
	direct   ikePath
	listener *serverPacketListener
	peer     netip.AddrPort
	local    packetSource
}

func (r pathRef) path() ikePath {
	if r.direct != nil {
		return r.direct
	}
	return r.listener.pathFor(r)
}

func samePath(left ikePath, right ikePath) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.ref() == right.ref()
}

type pathReceiver interface {
	receiveIKE(ref pathRef, buffer *buf.Buffer)
	receiveESP(ref pathRef, buffer *buf.Buffer)
	pathFailed(path ikePath, err error)
}

type pathReadOptions struct {
	incomingHeadroom func() int
	mtu              uint32
}

func (o pathReadOptions) udpWaitOptions(readOverhead int) N.ReadWaitOptions {
	options := N.ReadWaitOptions{
		FrontHeadroom: max(0, o.incomingHeadroom()-espMinimumHeaderLength),
		ReadOverhead:  readOverhead,
	}
	maxDatagram := max(outerMTU, int(o.mtu)+dataPacketFrontHeadroom+ikeTCPLengthSize+dataPacketRearHeadroom)
	if maxDatagram+readOverhead+options.FrontHeadroom > buf.UDPBufferSize {
		options.MTU = maxDatagram
	}
	return options
}

func describePeer(preposition string, peer netip.AddrPort) string {
	if !peer.IsValid() {
		return ""
	}
	return preposition + peer.String()
}

func ipHeaderLength(address netip.Addr) int {
	if address.Unmap().Is4() {
		return header.IPv4MinimumSize
	}
	return header.IPv6MinimumSize
}

func encapsulationOverhead(peer netip.Addr, tcpEncapsulation bool) int {
	if tcpEncapsulation {
		return ipHeaderLength(peer) + header.TCPHeaderMaximumSize + ikeTCPLengthSize
	}
	return ipHeaderLength(peer) + header.UDPMinimumSize
}

func udpPathTraits(encapsulated bool, local netip.AddrPort, peer netip.AddrPort) pathTraits {
	transport := TransportUDP
	if encapsulated {
		transport = TransportUDPEncapsulation
	}
	return pathTraits{
		transport:    transport,
		datagram:     true,
		encapsulated: encapsulated,
		fragmentSize: ikeMinimumPathMTU - ipHeaderLength(peer.Addr()) - header.UDPMinimumSize - nonESPMarkerLength,
		overhead:     encapsulationOverhead(peer.Addr(), false),
		local:        local,
		peer:         peer,
	}
}

func tcpPathTraits(local netip.AddrPort, peer netip.AddrPort) pathTraits {
	return pathTraits{
		transport:    TransportTCP,
		encapsulated: true,
		overhead:     encapsulationOverhead(peer.Addr(), true),
		local:        local,
		peer:         peer,
	}
}

func newUDPControlBuffers(packets [][]byte, encapsulated bool) []*buf.Buffer {
	markerLength := 0
	if encapsulated {
		markerLength = nonESPMarkerLength
	}
	return common.Map(packets, func(packet []byte) *buf.Buffer {
		buffer := buf.NewSize(markerLength + len(packet))
		if markerLength > 0 {
			clear(buffer.Extend(markerLength))
		}
		common.Must1(buffer.Write(packet))
		return buffer
	})
}

func newKeepaliveBuffer() *buf.Buffer {
	buffer := buf.NewSize(natKeepaliveLength)
	common.Must(buffer.WriteByte(natKeepaliveByte))
	return buffer
}

type inboundKind uint8

const (
	inboundDrop inboundKind = iota
	inboundIKE
	inboundESP
)

func classifyEncapsulated(buffer *buf.Buffer) inboundKind {
	data := buffer.Bytes()
	if len(data) == natKeepaliveLength && data[0] == natKeepaliveByte {
		return inboundDrop
	}
	if len(data) >= nonESPMarkerLength && binary.BigEndian.Uint32(data) == 0 {
		if len(data) < nonESPMarkerLength+ikeHeaderLength {
			return inboundDrop
		}
		buffer.Advance(nonESPMarkerLength)
		return inboundIKE
	}
	if len(data) < espHeaderLength {
		return inboundDrop
	}
	return inboundESP
}

func classifyPlain(buffer *buf.Buffer) inboundKind {
	if buffer.Len() < ikeHeaderLength {
		return inboundDrop
	}
	return inboundIKE
}

func deliverInbound(receiver pathReceiver, ref pathRef, buffer *buf.Buffer, encapsulated bool) {
	var kind inboundKind
	if encapsulated {
		kind = classifyEncapsulated(buffer)
	} else {
		kind = classifyPlain(buffer)
	}
	switch kind {
	case inboundIKE:
		receiver.receiveIKE(ref, buffer)
	case inboundESP:
		receiver.receiveESP(ref, buffer)
	default:
		buffer.Release()
	}
}
