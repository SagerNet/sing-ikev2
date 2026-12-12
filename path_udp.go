package ikev2

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type clientUDPPath struct {
	conn         net.Conn
	packetConn   N.NetPacketConn
	writer       N.ConnectedPacketBatchWriter
	readOverhead int
	dialed       M.Socksaddr
	pathTraits   pathTraits
	cancelConn   context.CancelFunc
	closed       atomic.Bool
}

func newClientUDPPath(conn net.Conn, destination M.Socksaddr, encapsulated bool) *clientUDPPath {
	packetConn := bufio.NewUnbindPacketConn(conn)
	var writer N.ConnectedPacketBatchWriter
	if N.CalculateFrontHeadroom(packetConn) == 0 && N.CalculateRearHeadroom(packetConn) == 0 {
		writer = bufio.NewConnectedPacketBatchWriter(packetConn)
	}
	local, peer := resolvePathEndpoints(conn, destination)
	return &clientUDPPath{
		conn:         conn,
		packetConn:   packetConn,
		writer:       writer,
		readOverhead: N.CalculateReaderOverhead(packetConn),
		dialed:       destination,
		pathTraits:   udpPathTraits(encapsulated, local, peer),
	}
}

func (p *clientUDPPath) ref() pathRef {
	return pathRef{direct: p}
}

func (p *clientUDPPath) traits() pathTraits {
	return p.pathTraits
}

func (p *clientUDPPath) destination() M.Socksaddr {
	return p.dialed
}

func (p *clientUDPPath) writeIKE(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	buffers := newUDPControlBuffers(packets, p.pathTraits.encapsulated)
	if p.writer != nil {
		return p.writer.WriteConnectedPacketBatch(buffers)
	}
	defer buf.ReleaseMulti(buffers)
	for _, buffer := range buffers {
		_, err := p.conn.Write(buffer.Bytes())
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *clientUDPPath) writeESP(buffers []*buf.Buffer) error {
	if p.writer != nil {
		return p.writer.WriteConnectedPacketBatch(buffers)
	}
	defer buf.ReleaseMulti(buffers)
	var packetTooBig error
	for _, buffer := range buffers {
		_, err := p.conn.Write(buffer.Bytes())
		if err != nil {
			if N.IsPacketTooBig(err) {
				packetTooBig = err
				continue
			}
			return err
		}
	}
	return packetTooBig
}

func (p *clientUDPPath) writeKeepalive() error {
	if p.writer != nil {
		return p.writer.WriteConnectedPacketBatch([]*buf.Buffer{newKeepaliveBuffer()})
	}
	_, err := p.conn.Write([]byte{natKeepaliveByte})
	return err
}

func (p *clientUDPPath) close() error {
	if p.closed.Swap(true) {
		return nil
	}
	err := p.conn.Close()
	if p.cancelConn != nil {
		p.cancelConn()
	}
	return err
}

func (p *clientUDPPath) serve(receiver pathReceiver, options pathReadOptions) {
	ref := p.ref()
	encapsulated := p.pathTraits.encapsulated
	waiter, created := bufio.CreateConnectedPacketBatchReadWaiter(p.packetConn)
	if created {
		readOptions := options.udpWaitOptions(p.readOverhead)
		needCopy := waiter.InitializeReadWaiter(readOptions)
		for {
			currentOptions := options.udpWaitOptions(p.readOverhead)
			if currentOptions != readOptions {
				readOptions = currentOptions
				needCopy = waiter.InitializeReadWaiter(readOptions)
			}
			buffers, _, err := waiter.WaitReadConnectedPackets()
			if err != nil {
				receiver.pathFailed(p, err)
				return
			}
			for _, buffer := range buffers {
				if needCopy {
					buffer = readOptions.Copy(buffer)
				}
				deliverInbound(receiver, ref, buffer, encapsulated)
			}
		}
	}
	for {
		buffer := options.udpWaitOptions(p.readOverhead).NewPacketBuffer()
		_, err := p.packetConn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			receiver.pathFailed(p, err)
			return
		}
		deliverInbound(receiver, ref, buffer, encapsulated)
	}
}

type serverUDPPath struct {
	listener   *serverPacketListener
	peer       netip.AddrPort
	local      packetSource
	control    []byte
	pathTraits pathTraits
}

func (p *serverUDPPath) ref() pathRef {
	return pathRef{listener: p.listener, peer: p.peer, local: p.local}
}

func (p *serverUDPPath) traits() pathTraits {
	return p.pathTraits
}

func (p *serverUDPPath) writeIKE(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	if p.listener.msgWriter == nil || len(p.control) == 0 {
		return p.listener.writeBatch(newUDPControlBuffers(packets, p.listener.natTraversal), p.peer)
	}
	for _, packet := range packets {
		if p.listener.natTraversal {
			packet = append(make([]byte, nonESPMarkerLength, nonESPMarkerLength+len(packet)), packet...)
		}
		_, _, err := p.listener.msgWriter.WriteMsgUDPAddrPort(packet, p.control, p.peer)
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *serverUDPPath) writeESP(buffers []*buf.Buffer) error {
	if p.listener.msgWriter == nil || len(p.control) == 0 {
		return p.listener.writeBatch(buffers, p.peer)
	}
	defer buf.ReleaseMulti(buffers)
	var packetTooBig error
	for _, buffer := range buffers {
		_, _, err := p.listener.msgWriter.WriteMsgUDPAddrPort(buffer.Bytes(), p.control, p.peer)
		if err != nil {
			if N.IsPacketTooBig(err) {
				packetTooBig = err
				continue
			}
			return err
		}
	}
	return packetTooBig
}

func (p *serverUDPPath) writeKeepalive() error {
	if p.listener.msgWriter == nil || len(p.control) == 0 {
		return p.listener.writeBatch([]*buf.Buffer{newKeepaliveBuffer()}, p.peer)
	}
	_, _, err := p.listener.msgWriter.WriteMsgUDPAddrPort([]byte{natKeepaliveByte}, p.control, p.peer)
	return err
}

func resolvePathEndpoints(conn net.Conn, destination M.Socksaddr) (local netip.AddrPort, peer netip.AddrPort) {
	if destination.IsDomain() {
		return netip.AddrPort{}, netip.AddrPort{}
	}
	if !destination.IsValid() {
		return M.SocksaddrFromNet(conn.LocalAddr()).Unwrap().AddrPort(), M.SocksaddrFromNet(conn.RemoteAddr()).Unwrap().AddrPort()
	}
	peer = netip.AddrPortFrom(destination.Addr.Unmap(), destination.Port)
	var socketLocal, socketRemote net.Addr
	if socket, loaded := common.Cast[*net.UDPConn](conn); loaded {
		socketLocal, socketRemote = socket.LocalAddr(), socket.RemoteAddr()
	} else if socket, loaded := common.Cast[*net.TCPConn](conn); loaded {
		socketLocal, socketRemote = socket.LocalAddr(), socket.RemoteAddr()
	}
	if socketRemote != nil && M.SocksaddrFromNet(socketRemote).Unwrap().Addr == peer.Addr() {
		local = M.SocksaddrFromNet(socketLocal).Unwrap().AddrPort()
	}
	return local, peer
}
