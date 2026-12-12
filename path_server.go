package ikev2

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	serverTCPPrefixTimeout      = 10 * time.Second
	serverTCPUnheldTimeout      = 30 * time.Second
	serverReadRetryMinimumDelay = 5 * time.Millisecond
	serverReadRetryMaximumDelay = time.Second
)

type udpMessageReader interface {
	ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error)
}

type udpMessageWriter interface {
	WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error)
}

type serverPacketListener struct {
	packetConn    net.PacketConn
	conn          N.NetPacketConn
	writer        N.PacketBatchWriter
	msgReader     udpMessageReader
	msgWriter     udpMessageWriter
	readOverhead  int
	listenAddress netip.AddrPort
	natTraversal  bool
	writeAccess   sync.Mutex
	destinations  []M.Socksaddr
}

type serverTransport struct {
	ctx         context.Context
	logger      logger.ContextLogger
	options     pathReadOptions
	receiver    pathReceiver
	listeners   []*serverPacketListener
	tcpListener net.Listener
	tcpAccess   sync.Mutex
	tcpStreams  map[*tcpPath]struct{}
	closed      bool
	readerWait  sync.WaitGroup
}

func newServerTransport(ctx context.Context, logger logger.ContextLogger, transport ServerTransportOptions, options pathReadOptions, receiver pathReceiver) (*serverTransport, error) {
	if len(transport.PacketConns) == 0 && transport.TCPListener == nil {
		return nil, E.New("missing packet connection or TCP listener")
	}
	serverTransport := &serverTransport{
		ctx:         ctx,
		logger:      logger,
		options:     options,
		receiver:    receiver,
		tcpListener: transport.TCPListener,
		tcpStreams:  make(map[*tcpPath]struct{}),
	}
	for _, packetConn := range transport.PacketConns {
		serverTransport.listeners = append(serverTransport.listeners, newServerPacketListener(packetConn))
	}
	return serverTransport, nil
}

func newServerPacketListener(packetConn ServerPacketConn) *serverPacketListener {
	listenAddress := M.SocksaddrFromNet(packetConn.Conn.LocalAddr()).Unwrap()
	conn := bufio.NewPacketConn(packetConn.Conn)
	zeroHeadroom := N.CalculateFrontHeadroom(conn) == 0 && N.CalculateRearHeadroom(conn) == 0
	var writer N.PacketBatchWriter
	if zeroHeadroom {
		writer = bufio.NewPacketBatchWriter(conn)
	}
	listener := &serverPacketListener{
		packetConn:    packetConn.Conn,
		conn:          conn,
		writer:        writer,
		readOverhead:  N.CalculateReaderOverhead(conn),
		listenAddress: listenAddress.AddrPort(),
		natTraversal:  packetConn.NATTraversal,
	}
	if listenAddress.Addr.IsUnspecified() {
		listener.msgReader, listener.msgWriter = resolvePacketDestinationIO(packetConn.Conn, zeroHeadroom)
	}
	return listener
}

func resolvePacketDestinationIO(raw net.PacketConn, zeroHeadroom bool) (udpMessageReader, udpMessageWriter) {
	udpConn, hasUDPConn := common.Cast[*net.UDPConn](raw)
	if hasUDPConn && !enablePacketDestination(udpConn) {
		return nil, nil
	}
	msgReader := unwrapUDPMessageReader(raw)
	if msgReader == nil {
		return nil, nil
	}
	var msgWriter udpMessageWriter
	if zeroHeadroom {
		msgWriter = unwrapUDPMessageWriter(raw)
	}
	return msgReader, msgWriter
}

func unwrapUDPMessageReader(current any) udpMessageReader {
	for current != nil {
		if reader, ok := current.(udpMessageReader); ok {
			return reader
		}
		if policy, hasPolicy := current.(N.ReaderWithUpstream); !hasPolicy || !policy.ReaderReplaceable() {
			return nil
		}
		if upstream, hasUpstream := current.(N.WithUpstreamReader); hasUpstream {
			current = upstream.UpstreamReader()
			continue
		}
		if upstream, hasUpstream := current.(common.WithUpstream); hasUpstream {
			current = upstream.Upstream()
			continue
		}
		return nil
	}
	return nil
}

func unwrapUDPMessageWriter(current any) udpMessageWriter {
	for current != nil {
		if writer, ok := current.(udpMessageWriter); ok {
			return writer
		}
		if policy, hasPolicy := current.(N.WriterWithUpstream); !hasPolicy || !policy.WriterReplaceable() {
			return nil
		}
		if upstream, hasUpstream := current.(N.WithUpstreamWriter); hasUpstream {
			current = upstream.UpstreamWriter()
			continue
		}
		if upstream, hasUpstream := current.(common.WithUpstream); hasUpstream {
			current = upstream.Upstream()
			continue
		}
		return nil
	}
	return nil
}

func (t *serverTransport) start() {
	for _, listener := range t.listeners {
		t.readerWait.Add(1)
		go t.readPacketListener(listener)
	}
	if t.tcpListener != nil {
		t.readerWait.Add(1)
		go t.acceptTCP()
	}
}

func (t *serverTransport) close() error {
	t.tcpAccess.Lock()
	t.closed = true
	t.tcpAccess.Unlock()
	var err error
	for _, listener := range t.listeners {
		err = E.Errors(err, listener.packetConn.Close())
	}
	if t.tcpListener != nil {
		err = E.Errors(err, t.tcpListener.Close())
	}
	t.tcpAccess.Lock()
	for stream := range t.tcpStreams {
		stream.close()
	}
	t.tcpAccess.Unlock()
	t.readerWait.Wait()
	return err
}

func (t *serverTransport) additionalAddresses(current ikePath) []netip.Addr {
	currentListener := current.ref().listener
	if currentListener == nil || !currentListener.natTraversal {
		return nil
	}
	port := currentListener.listenAddress.Port()
	currentLocal := current.traits().local.Addr()
	var addresses []netip.Addr
	for _, listener := range t.listeners {
		if !listener.natTraversal || listener.listenAddress.Port() != port {
			continue
		}
		address := listener.listenAddress.Addr().Unmap()
		if !address.IsValid() || address.IsUnspecified() || address == currentLocal || slices.Contains(addresses, address) {
			continue
		}
		addresses = append(addresses, address)
	}
	return addresses
}

func (t *serverTransport) readPacketListener(listener *serverPacketListener) {
	defer t.readerWait.Done()
	if listener.msgReader != nil {
		t.readPacketListenerWithDestination(listener)
		return
	}
	var retryDelay time.Duration
	waiter, created := bufio.CreatePacketBatchReadWaiter(listener.conn)
	if created {
		readOptions := t.options.udpWaitOptions(listener.readOverhead)
		needCopy := waiter.InitializeReadWaiter(readOptions)
		for {
			currentOptions := t.options.udpWaitOptions(listener.readOverhead)
			if currentOptions != readOptions {
				readOptions = currentOptions
				needCopy = waiter.InitializeReadWaiter(readOptions)
			}
			buffers, sources, err := waiter.WaitReadPackets()
			if err != nil {
				if !t.waitReadRetry("read IKEv2 UDP transport", err, &retryDelay) {
					return
				}
				continue
			}
			retryDelay = 0
			for i, buffer := range buffers {
				if needCopy {
					buffer = readOptions.Copy(buffer)
				}
				listener.deliver(t.receiver, buffer, sources[i].Unwrap().AddrPort(), packetSource{})
			}
		}
	}
	for {
		buffer := t.options.udpWaitOptions(listener.readOverhead).NewPacketBuffer()
		source, err := listener.conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			if !t.waitReadRetry("read IKEv2 UDP transport", err, &retryDelay) {
				return
			}
			continue
		}
		retryDelay = 0
		listener.deliver(t.receiver, buffer, source.Unwrap().AddrPort(), packetSource{})
	}
}

func (t *serverTransport) readPacketListenerWithDestination(listener *serverPacketListener) {
	control := make([]byte, packetDestinationControlSize)
	var retryDelay time.Duration
	for {
		readOptions := t.options.udpWaitOptions(listener.readOverhead)
		buffer := readOptions.NewPacketBuffer()
		n, source, local, err := readPacketWithDestination(listener.msgReader, buffer.FreeBytes(), control)
		if err != nil {
			buffer.Release()
			if !t.waitReadRetry("read IKEv2 UDP transport", err, &retryDelay) {
				return
			}
			continue
		}
		retryDelay = 0
		buffer.Truncate(n)
		readOptions.PostReturn(buffer)
		listener.deliver(t.receiver, buffer, source, local)
	}
}

func (t *serverTransport) waitReadRetry(operation string, err error, retryDelay *time.Duration) bool {
	if t.ctx.Err() != nil || E.IsClosedOrCanceled(err) {
		return false
	}
	if E.IsTimeout(err) {
		*retryDelay = 0
		return true
	}
	*retryDelay = min(max(*retryDelay*2, serverReadRetryMinimumDelay), serverReadRetryMaximumDelay)
	t.logger.WarnContext(t.ctx, operation, ": ", err, ", retrying in ", *retryDelay)
	timer := time.NewTimer(*retryDelay)
	defer timer.Stop()
	select {
	case <-t.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (t *serverTransport) acceptTCP() {
	defer t.readerWait.Done()
	var retryDelay time.Duration
	for {
		conn, err := t.tcpListener.Accept()
		if err != nil {
			if !t.waitReadRetry("accept IKEv2 TCP connection", err, &retryDelay) {
				return
			}
			continue
		}
		retryDelay = 0
		stream := newTCPPath(conn, M.Socksaddr{}, true)
		t.tcpAccess.Lock()
		if t.closed {
			t.tcpAccess.Unlock()
			stream.close()
			return
		}
		t.tcpStreams[stream] = struct{}{}
		t.readerWait.Add(1)
		t.tcpAccess.Unlock()
		go t.serveTCP(stream)
	}
}

func (t *serverTransport) serveTCP(stream *tcpPath) {
	defer t.readerWait.Done()
	defer func() {
		t.tcpAccess.Lock()
		delete(t.tcpStreams, stream)
		t.tcpAccess.Unlock()
	}()
	unheldTimer := time.AfterFunc(serverTCPUnheldTimeout, func() {
		if !stream.everHeld() {
			stream.close()
		}
	})
	defer unheldTimer.Stop()
	_ = stream.conn.SetReadDeadline(time.Now().Add(serverTCPPrefixTimeout))
	err := stream.readStreamPrefix()
	if err != nil {
		stream.close()
		t.logger.DebugContext(t.ctx, "discard IKE TCP stream", describePeer(" from ", stream.pathTraits.peer), ": ", err)
		return
	}
	_ = stream.conn.SetReadDeadline(time.Time{})
	stream.serve(t.receiver, t.options)
}

func (l *serverPacketListener) pathFor(ref pathRef) ikePath {
	local := l.listenAddress
	if ref.local.addr.IsValid() {
		local = netip.AddrPortFrom(ref.local.addr, l.listenAddress.Port())
	}
	path := &serverUDPPath{
		listener:   l,
		peer:       ref.peer,
		local:      ref.local,
		pathTraits: udpPathTraits(l.natTraversal, local, ref.peer),
	}
	if l.msgWriter != nil {
		path.control = buildPacketSource(ref.local)
	}
	return path
}

func (l *serverPacketListener) deliver(receiver pathReceiver, buffer *buf.Buffer, source netip.AddrPort, local packetSource) {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	deliverInbound(receiver, pathRef{listener: l, peer: source, local: local}, buffer, l.natTraversal)
}

func (l *serverPacketListener) writeBatch(buffers []*buf.Buffer, peer netip.AddrPort) error {
	if l.writer == nil {
		defer buf.ReleaseMulti(buffers)
		destination := net.UDPAddrFromAddrPort(peer)
		var packetTooBig error
		for _, buffer := range buffers {
			_, err := l.packetConn.WriteTo(buffer.Bytes(), destination)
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
	l.writeAccess.Lock()
	destination := M.SocksaddrFromNetIP(peer)
	l.destinations = l.destinations[:0]
	for range buffers {
		l.destinations = append(l.destinations, destination)
	}
	err := l.writer.WritePacketBatch(buffers, l.destinations)
	l.writeAccess.Unlock()
	return err
}
