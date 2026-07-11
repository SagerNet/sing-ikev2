package ikev2

import (
	"bytes"
	"encoding/binary"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	ikeTCPLengthSize     = 2
	tcpReadBufferSize    = math.MaxUint16 + 1
	nonESPMarkerLength   = 4
	outerMTU             = 1500
	ikeMinimumPathMTU    = 1280
	udpHeaderLength      = 8
	tcpHeaderLength      = 60
	tcpFinalWriteTimeout = 2 * time.Second
)

var ikeTCPStreamPrefix = []byte("IKETCP")

type ikePath interface {
	writeIKE(packets [][]byte) error
	writeFinalIKE(packets [][]byte) error
	writeESP(buffers []*buf.Buffer) error
	localAddress() netip.AddrPort
	peerAddress() netip.AddrPort
	fragmentSize() int
	outerFrontHeadroom() int
	outerRearHeadroom() int
	close() error
}

type packetSourceBatchWriter interface {
	writeBatch(buffers []*buf.Buffer, control []byte, peer netip.AddrPort) error
}

type clientUDPPath struct {
	conn          net.Conn
	packetConn    N.NetPacketConn
	writer        N.ConnectedPacketBatchWriter
	frontHeadroom int
	rearHeadroom  int
	readOverhead  int
	local         netip.AddrPort
	peer          netip.AddrPort
	natTraversal  bool
}

type serverPacketListener struct {
	conn          N.NetPacketConn
	writer        N.PacketBatchWriter
	frontHeadroom int
	rearHeadroom  int
	readOverhead  int
	listenAddress netip.AddrPort
	udpConn       *net.UDPConn
	sourceWriter  packetSourceBatchWriter
	natTraversal  bool
	writeAccess   sync.Mutex
	destinations  []M.Socksaddr
}

type udpPacketRoute struct {
	listener *serverPacketListener
	peer     netip.AddrPort
	local    packetSource
}

type serverUDPPath struct {
	listener *serverPacketListener
	peer     netip.AddrPort
	local    packetSource
	control  atomic.Pointer[[]byte]
}

type tcpPath struct {
	conn          net.Conn
	readBuffer    []byte
	readStart     int
	readEnd       int
	writer        N.VectorisedWriter
	frontHeadroom int
	rearHeadroom  int
	local         netip.AddrPort
	peer          netip.AddrPort
	writeTimeout  time.Duration
	writeAccess   sync.Mutex
	closed        atomic.Bool
	bound         atomic.Bool
	sessions      map[*ikeSession]struct{}
}

func ipHeaderLength(address netip.Addr) int {
	if address.Is4() {
		return 20
	}
	return 40
}

func udpFragmentSize(peer netip.AddrPort) int {
	return ikeMinimumPathMTU - ipHeaderLength(peer.Addr()) - udpHeaderLength - nonESPMarkerLength
}

func encapsulationOverhead(peer netip.Addr, tcpEncapsulation bool) int {
	if tcpEncapsulation {
		return ipHeaderLength(peer) + tcpHeaderLength + ikeTCPLengthSize
	}
	return ipHeaderLength(peer) + udpHeaderLength
}

func frameIKEPacket(packet []byte, natTraversal bool) []byte {
	if !natTraversal {
		return packet
	}
	return append(make([]byte, nonESPMarkerLength, nonESPMarkerLength+len(packet)), packet...)
}

func frameUDPControlBuffers(packets [][]byte, natTraversal bool, frontHeadroom int, rearHeadroom int) []*buf.Buffer {
	markerLength := 0
	if natTraversal {
		markerLength = nonESPMarkerLength
	}
	buffers := make([]*buf.Buffer, len(packets))
	for i, packet := range packets {
		buffer := buf.NewSize(frontHeadroom + markerLength + len(packet) + rearHeadroom)
		buffer.Advance(frontHeadroom)
		if markerLength > 0 {
			clear(buffer.Extend(markerLength))
		}
		common.Must1(buffer.Write(packet))
		buffers[i] = buffer
	}
	return buffers
}

func udpReadWaitOptions(incomingHeadroom int, configuredMTU uint32, readOverhead int) N.ReadWaitOptions {
	options := N.ReadWaitOptions{
		FrontHeadroom: max(0, incomingHeadroom-espMinimumHeaderLength),
		ReadOverhead:  readOverhead,
	}
	maxDatagram := max(outerMTU, int(configuredMTU)+PacketFrontHeadroom+PacketRearHeadroom)
	if maxDatagram+readOverhead+options.FrontHeadroom > buf.UDPBufferSize {
		options.MTU = maxDatagram
	}
	return options
}

func resolvePathEndpoints(conn net.Conn, destination M.Socksaddr) (local netip.AddrPort, peer netip.AddrPort) {
	if !destination.IsValid() {
		if socket, loaded := common.Cast[*net.UDPConn](conn); loaded {
			return M.SocksaddrFromNet(socket.LocalAddr()).Unwrap().AddrPort(), M.SocksaddrFromNet(socket.RemoteAddr()).Unwrap().AddrPort()
		}
		if socket, loaded := common.Cast[*net.TCPConn](conn); loaded {
			return M.SocksaddrFromNet(socket.LocalAddr()).Unwrap().AddrPort(), M.SocksaddrFromNet(socket.RemoteAddr()).Unwrap().AddrPort()
		}
		return netip.AddrPort{}, M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap().AddrPort()
	}
	if destination.IsDomain() {
		return netip.AddrPort{}, netip.AddrPort{}
	}
	peer = netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port)
	if socket, loaded := common.Cast[*net.UDPConn](conn); loaded {
		if M.SocksaddrFromNet(socket.RemoteAddr()).Unwrap().Addr == peer.Addr() {
			local = M.SocksaddrFromNet(socket.LocalAddr()).Unwrap().AddrPort()
		}
	} else if socket, loaded := common.Cast[*net.TCPConn](conn); loaded {
		if M.SocksaddrFromNet(socket.RemoteAddr()).Unwrap().Addr == peer.Addr() {
			local = M.SocksaddrFromNet(socket.LocalAddr()).Unwrap().AddrPort()
		}
	}
	return local, peer
}

func newClientUDPPath(conn net.Conn, destination M.Socksaddr, natTraversal bool) *clientUDPPath {
	packetConn := bufio.NewUnbindPacketConn(conn)
	writer := bufio.NewConnectedPacketBatchWriter(packetConn)
	local, peer := resolvePathEndpoints(conn, destination)
	return &clientUDPPath{
		conn:          conn,
		packetConn:    packetConn,
		writer:        writer,
		frontHeadroom: max(N.CalculateFrontHeadroom(conn), N.CalculateFrontHeadroom(writer)),
		rearHeadroom:  max(N.CalculateRearHeadroom(conn), N.CalculateRearHeadroom(writer)),
		readOverhead:  N.CalculateReaderOverhead(packetConn),
		local:         local,
		peer:          peer,
		natTraversal:  natTraversal,
	}
}

func (p *clientUDPPath) writeIKE(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	return p.writer.WriteConnectedPacketBatch(frameUDPControlBuffers(packets, p.natTraversal, p.frontHeadroom, p.rearHeadroom))
}

func (p *clientUDPPath) writeFinalIKE(packets [][]byte) error {
	return p.writeIKE(packets)
}

func (p *clientUDPPath) writeKeepalive() error {
	buffer := buf.NewSize(p.frontHeadroom + 1 + p.rearHeadroom)
	buffer.Advance(p.frontHeadroom)
	common.Must(buffer.WriteByte(0xff))
	return p.writer.WriteConnectedPacketBatch([]*buf.Buffer{buffer})
}

func (p *clientUDPPath) writeESP(buffers []*buf.Buffer) error {
	return p.writer.WriteConnectedPacketBatch(buffers)
}

func (p *clientUDPPath) localAddress() netip.AddrPort {
	return p.local
}

func (p *clientUDPPath) peerAddress() netip.AddrPort {
	return p.peer
}

func (p *clientUDPPath) fragmentSize() int {
	return udpFragmentSize(p.peer)
}

func (p *clientUDPPath) outerFrontHeadroom() int {
	return p.frontHeadroom
}

func (p *clientUDPPath) outerRearHeadroom() int {
	return p.rearHeadroom
}

func (p *clientUDPPath) close() error {
	return p.conn.Close()
}

func (l *serverPacketListener) writeBatch(buffers []*buf.Buffer, peer netip.AddrPort) error {
	l.writeAccess.Lock()
	if cap(l.destinations) < len(buffers) {
		l.destinations = make([]M.Socksaddr, len(buffers))
	} else {
		l.destinations = l.destinations[:len(buffers)]
	}
	destination := M.SocksaddrFromNetIP(peer)
	for i := range l.destinations {
		l.destinations[i] = destination
	}
	err := l.writer.WritePacketBatch(buffers, l.destinations)
	l.destinations = l.destinations[:0]
	l.writeAccess.Unlock()
	return err
}

func (r udpPacketRoute) matchesPath(path ikePath) bool {
	udpPath, isUDP := path.(*serverUDPPath)
	return isUDP && udpPath.listener == r.listener && udpPath.peer == r.peer && udpPath.local == r.local
}

func (r udpPacketRoute) toPath() *serverUDPPath {
	return &serverUDPPath{
		listener: r.listener,
		peer:     r.peer,
		local:    r.local,
	}
}

func (p *serverUDPPath) sourceControl() []byte {
	if p.listener.udpConn == nil || !p.local.addr.IsValid() {
		return nil
	}
	control := p.control.Load()
	if control == nil {
		built := buildPacketSource(p.local)
		control = &built
		p.control.Store(control)
	}
	return *control
}

func (p *serverUDPPath) writeIKE(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	control := p.sourceControl()
	if control == nil {
		return p.listener.writeBatch(frameUDPControlBuffers(packets, p.listener.natTraversal, p.listener.frontHeadroom, p.listener.rearHeadroom), p.peer)
	}
	for _, packet := range packets {
		_, _, err := p.listener.udpConn.WriteMsgUDPAddrPort(frameIKEPacket(packet, p.listener.natTraversal), control, p.peer)
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *serverUDPPath) writeFinalIKE(packets [][]byte) error {
	return p.writeIKE(packets)
}

func (p *serverUDPPath) writeESP(buffers []*buf.Buffer) error {
	control := p.sourceControl()
	if control != nil {
		if p.listener.sourceWriter != nil {
			return p.listener.sourceWriter.writeBatch(buffers, control, p.peer)
		}
		defer buf.ReleaseMulti(buffers)
		var messageTooLongErr error
		for _, buffer := range buffers {
			_, _, err := p.listener.udpConn.WriteMsgUDPAddrPort(buffer.Bytes(), control, p.peer)
			if err != nil {
				if N.IsPacketTooBig(err) {
					messageTooLongErr = err
					continue
				}
				return err
			}
		}
		return messageTooLongErr
	}
	return p.listener.writeBatch(buffers, p.peer)
}

func (p *serverUDPPath) localAddress() netip.AddrPort {
	if p.local.addr.IsValid() {
		return netip.AddrPortFrom(p.local.addr, p.listener.listenAddress.Port())
	}
	return p.listener.listenAddress
}

func (p *serverUDPPath) peerAddress() netip.AddrPort {
	return p.peer
}

func (p *serverUDPPath) fragmentSize() int {
	return udpFragmentSize(p.peer)
}

func (p *serverUDPPath) outerFrontHeadroom() int {
	if p.listener.udpConn != nil && p.local.addr.IsValid() {
		return 0
	}
	return p.listener.frontHeadroom
}

func (p *serverUDPPath) outerRearHeadroom() int {
	if p.listener.udpConn != nil && p.local.addr.IsValid() {
		return 0
	}
	return p.listener.rearHeadroom
}

func (p *serverUDPPath) close() error {
	return nil
}

func newTCPPath(conn net.Conn, destination M.Socksaddr, writeTimeout time.Duration) *tcpPath {
	writer := bufio.NewVectorisedWriter(conn)
	local, peer := resolvePathEndpoints(conn, destination)
	return &tcpPath{
		conn:          conn,
		readBuffer:    make([]byte, tcpReadBufferSize),
		writer:        writer,
		frontHeadroom: max(N.CalculateFrontHeadroom(conn), N.CalculateFrontHeadroom(writer)),
		rearHeadroom:  max(N.CalculateRearHeadroom(conn), N.CalculateRearHeadroom(writer)),
		local:         local,
		peer:          peer,
		writeTimeout:  writeTimeout,
	}
}

func (p *tcpPath) writeIKE(packets [][]byte) error {
	buffers, err := p.frameTCPIKEPackets(packets)
	if err != nil {
		return err
	}
	return p.writeFrames(buffers, time.Now().Add(p.writeTimeout))
}

func (p *tcpPath) writeFinalIKE(packets [][]byte) error {
	buffers, err := p.frameTCPIKEPackets(packets)
	if err != nil {
		return err
	}
	return p.writeFrames(buffers, time.Now().Add(tcpFinalWriteTimeout))
}

func (p *tcpPath) frameTCPIKEPackets(packets [][]byte) ([]*buf.Buffer, error) {
	buffers := make([]*buf.Buffer, 0, len(packets))
	for _, packet := range packets {
		frameLength := ikeTCPLengthSize + nonESPMarkerLength + len(packet)
		if frameLength > math.MaxUint16 {
			buf.ReleaseMulti(buffers)
			return nil, E.New("IKE TCP frame exceeds maximum length: ", frameLength)
		}
		buffer := buf.NewSize(p.frontHeadroom + frameLength + p.rearHeadroom)
		buffer.Advance(p.frontHeadroom)
		binary.BigEndian.PutUint16(buffer.Extend(ikeTCPLengthSize), uint16(frameLength))
		clear(buffer.Extend(nonESPMarkerLength))
		common.Must1(buffer.Write(packet))
		buffers = append(buffers, buffer)
	}
	return buffers, nil
}

func (p *tcpPath) writeESP(buffers []*buf.Buffer) error {
	for _, buffer := range buffers {
		if ikeTCPLengthSize+buffer.Len() > math.MaxUint16 {
			buf.ReleaseMulti(buffers)
			return E.New("ESP TCP frame exceeds maximum length: ", ikeTCPLengthSize+buffer.Len())
		}
		binary.BigEndian.PutUint16(buffer.ExtendHeader(ikeTCPLengthSize), uint16(buffer.Len()))
	}
	return p.writeFrames(buffers, time.Now().Add(p.writeTimeout))
}

func (p *tcpPath) writeFrames(buffers []*buf.Buffer, deadline time.Time) error {
	p.writeAccess.Lock()
	defer p.writeAccess.Unlock()
	err := p.conn.SetWriteDeadline(deadline)
	if err != nil {
		buf.ReleaseMulti(buffers)
		p.close()
		return E.Cause(err, "set IKE TCP write deadline")
	}
	err = p.writer.WriteVectorised(buffers)
	if err != nil {
		p.close()
		return E.Cause(err, "write IKE TCP frames")
	}
	return nil
}

func (p *tcpPath) ensureBuffered(length int) error {
	if p.readEnd-p.readStart >= length {
		return nil
	}
	if p.readStart == p.readEnd {
		p.readStart = 0
		p.readEnd = 0
	} else if len(p.readBuffer)-p.readStart < length {
		p.readEnd = copy(p.readBuffer, p.readBuffer[p.readStart:p.readEnd])
		p.readStart = 0
	}
	for p.readEnd-p.readStart < length {
		n, err := p.conn.Read(p.readBuffer[p.readEnd:])
		p.readEnd += n
		if err != nil && p.readEnd-p.readStart < length {
			return err
		}
	}
	return nil
}

func (p *tcpPath) readStreamPrefix() (bool, error) {
	err := p.ensureBuffered(len(ikeTCPStreamPrefix))
	if err != nil {
		return false, err
	}
	valid := bytes.Equal(p.readBuffer[p.readStart:p.readStart+len(ikeTCPStreamPrefix)], ikeTCPStreamPrefix)
	p.readStart += len(ikeTCPStreamPrefix)
	return valid, nil
}

func (p *tcpPath) readFrame(headroom func() int) (*buf.Buffer, error) {
	err := p.ensureBuffered(ikeTCPLengthSize)
	if err != nil {
		return nil, err
	}
	frameLength := int(binary.BigEndian.Uint16(p.readBuffer[p.readStart:p.readStart+ikeTCPLengthSize])) - ikeTCPLengthSize
	p.readStart += ikeTCPLengthSize
	if frameLength <= 0 {
		return nil, E.New("invalid IKE TCP frame length: ", frameLength+ikeTCPLengthSize)
	}
	err = p.ensureBuffered(frameLength)
	if err != nil {
		return nil, err
	}
	frontHeadroom := max(0, headroom()-espMinimumHeaderLength)
	buffer := buf.NewSize(frontHeadroom + frameLength)
	buffer.Advance(frontHeadroom)
	common.Must1(buffer.Write(p.readBuffer[p.readStart : p.readStart+frameLength]))
	p.readStart += frameLength
	return buffer, nil
}

func (p *tcpPath) localAddress() netip.AddrPort {
	return p.local
}

func (p *tcpPath) peerAddress() netip.AddrPort {
	return p.peer
}

func (p *tcpPath) fragmentSize() int {
	return 0
}

func (p *tcpPath) outerFrontHeadroom() int {
	return p.frontHeadroom
}

func (p *tcpPath) outerRearHeadroom() int {
	return p.rearHeadroom
}

func (p *tcpPath) close() error {
	if p.closed.Swap(true) {
		return nil
	}
	return p.conn.Close()
}
