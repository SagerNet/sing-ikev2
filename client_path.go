package ikev2

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func (c *Client) resolveServerDestinations(ctx context.Context, port uint16) ([]M.Socksaddr, error) {
	if c.options.Server.IsIP() {
		return []M.Socksaddr{M.SocksaddrFrom(c.options.Server.Addr.Unmap(), port)}, nil
	}
	var (
		addresses []netip.Addr
		err       error
	)
	switch {
	case c.options.LookupAddresses != nil:
		addresses, err = c.options.LookupAddresses(ctx, c.options.Server.Fqdn)
	case c.options.Dialer == N.SystemDialer:
		addresses, err = net.DefaultResolver.LookupNetIP(ctx, "ip", c.options.Server.Fqdn)
	default:
		return []M.Socksaddr{{Fqdn: c.options.Server.Fqdn, Port: port}}, nil
	}
	if err != nil {
		return nil, E.Cause(err, "resolve IKEv2 server ", c.options.Server.Fqdn)
	}
	var destinations []M.Socksaddr
	for _, address := range addresses {
		normalized := address.Unmap()
		if !normalized.IsValid() {
			continue
		}
		destination := M.SocksaddrFrom(normalized, port)
		if !slices.Contains(destinations, destination) {
			destinations = append(destinations, destination)
		}
	}
	if len(destinations) == 0 {
		return nil, E.New("IKEv2 server ", c.options.Server.Fqdn, " resolved to no addresses")
	}
	return destinations, nil
}

func (c *Client) dialInitialPath(session *ikeSession, port uint16, natTraversal bool, attemptOffset uint64) (ikePath, M.Socksaddr, error) {
	destinations, err := c.resolveServerDestinations(session.ctx, port)
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	startIndex := int(attemptOffset % uint64(len(destinations)))
	var dialErrors []error
	for offset := range destinations {
		destination := destinations[(startIndex+offset)%len(destinations)]
		path, dialErr := c.dialPath(session, destination, natTraversal)
		if dialErr == nil {
			return path, destination, nil
		}
		dialErrors = append(dialErrors, dialErr)
	}
	return nil, M.Socksaddr{}, E.Errors(dialErrors...)
}

func (c *Client) dialPath(session *ikeSession, destination M.Socksaddr, natTraversal bool) (ikePath, error) {
	dialDone := make(chan struct{})
	stopAbort := context.AfterFunc(session.ctx, func() {
		select {
		case <-dialDone:
		default:
			if !session.handshakeEstablished.Load() {
				session.cancelTransport()
			}
		}
	})
	defer func() {
		close(dialDone)
		stopAbort()
	}()
	if c.options.TCPEncapsulation {
		conn, err := c.options.Dialer.DialContext(session.transportCtx, N.NetworkTCP, destination)
		if err != nil {
			return nil, E.Cause(err, "connect IKEv2 TCP stream")
		}
		if session.ctx.Err() != nil {
			conn.Close()
			return nil, session.ctx.Err()
		}
		err = conn.SetWriteDeadline(time.Now().Add(session.runtime.requestTimeout))
		if err == nil {
			_, err = conn.Write(ikeTCPStreamPrefix)
		}
		if err == nil {
			err = conn.SetWriteDeadline(time.Time{})
		}
		if err != nil {
			conn.Close()
			return nil, E.Cause(err, "write IKE TCP stream prefix")
		}
		path := newTCPPath(conn, destination)
		go c.readTCPPath(session, path)
		return path, nil
	}
	conn, err := c.options.Dialer.DialContext(session.transportCtx, N.NetworkUDP, destination)
	if err != nil {
		return nil, E.Cause(err, "dial IKEv2 UDP")
	}
	if session.ctx.Err() != nil {
		conn.Close()
		return nil, session.ctx.Err()
	}
	path := newClientUDPPath(conn, destination, natTraversal)
	go c.readUDPPath(session, path)
	return path, nil
}

func (c *Client) floatDestination(session *ikeSession, initialDestination M.Socksaddr) M.Socksaddr {
	if peer := session.path.peerAddress().Addr(); peer.IsValid() {
		return M.SocksaddrFrom(peer, c.options.NATTraversalPort)
	}
	destination := initialDestination
	destination.Port = c.options.NATTraversalPort
	return destination
}

func (c *Client) buildMOBIKECandidates(ctx context.Context, currentPeer netip.Addr, additionalAddresses []netip.Addr) []M.Socksaddr {
	port := c.options.NATTraversalPort
	if c.options.TCPEncapsulation {
		port = c.options.TCPPort
	}
	var candidates []M.Socksaddr
	appendCandidate := func(candidate M.Socksaddr) {
		if candidate.IsValid() && !slices.Contains(candidates, candidate) {
			candidates = append(candidates, candidate)
		}
	}
	resolved, err := c.resolveServerDestinations(ctx, port)
	if err == nil {
		for _, destination := range resolved {
			appendCandidate(destination)
		}
	}
	for _, address := range additionalAddresses {
		if address.IsValid() {
			appendCandidate(M.SocksaddrFrom(address.Unmap(), port))
		}
	}
	if currentPeer.IsValid() {
		appendCandidate(M.SocksaddrFrom(currentPeer.Unmap(), port))
	}
	if len(candidates) == 0 {
		fallback := c.options.Server
		fallback.Port = port
		appendCandidate(fallback)
	}
	return candidates
}

func (c *Client) dialCandidatePaths(session *ikeSession, candidates []M.Socksaddr) {
	var dialErrors []error
	for index, destination := range candidates {
		path, err := c.dialPath(session, destination, true)
		if err == nil {
			var remaining []M.Socksaddr
			if index+1 < len(candidates) {
				remaining = slices.Clone(candidates[index+1:])
			}
			if !session.inbox.push(sessionEvent{kind: sessionEventPathDialed, path: path, candidates: remaining}) {
				path.close()
			}
			return
		}
		dialErrors = append(dialErrors, err)
	}
	session.inbox.push(sessionEvent{kind: sessionEventPathDialed, err: E.Errors(dialErrors...)})
}

func (c *Client) readUDPPath(session *ikeSession, path *clientUDPPath) {
	waiter, created := bufio.CreateConnectedPacketBatchReadWaiter(path.packetConn)
	if created {
		options := udpReadWaitOptions(c.options.IncomingPacketHeadroom(), c.options.MTU, path.readOverhead)
		needCopy := waiter.InitializeReadWaiter(options)
		for {
			currentOptions := udpReadWaitOptions(c.options.IncomingPacketHeadroom(), c.options.MTU, path.readOverhead)
			if currentOptions != options {
				options = currentOptions
				needCopy = waiter.InitializeReadWaiter(options)
			}
			buffers, _, err := waiter.WaitReadConnectedPackets()
			if err != nil {
				session.inbox.push(sessionEvent{kind: sessionEventPathFailed, path: path, err: err})
				return
			}
			for _, buffer := range buffers {
				if needCopy {
					buffer = options.Copy(buffer)
				}
				c.handleInbound(session, path, buffer, path.natTraversal)
			}
		}
	}
	for {
		options := udpReadWaitOptions(c.options.IncomingPacketHeadroom(), c.options.MTU, path.readOverhead)
		buffer := options.NewPacketBuffer()
		_, err := path.packetConn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			session.inbox.push(sessionEvent{kind: sessionEventPathFailed, path: path, err: err})
			return
		}
		c.handleInbound(session, path, buffer, path.natTraversal)
	}
}

func (c *Client) readTCPPath(session *ikeSession, path *tcpPath) {
	for {
		buffer, err := path.readFrame(c.options.IncomingPacketHeadroom)
		if err != nil {
			session.inbox.push(sessionEvent{kind: sessionEventPathFailed, path: path, err: err})
			return
		}
		c.handleInbound(session, path, buffer, true)
	}
}

func (c *Client) handleInbound(session *ikeSession, path ikePath, buffer *buf.Buffer, natTraversal bool) {
	data := buffer.Bytes()
	if natTraversal {
		if len(data) == 1 && data[0] == 0xff {
			buffer.Release()
			return
		}
		if len(data) >= nonESPMarkerLength && binary.BigEndian.Uint32(data) == 0 {
			buffer.Advance(nonESPMarkerLength)
		} else {
			c.deliverESP(session, path, buffer)
			return
		}
	} else if len(data) < ikeHeaderLength || binary.BigEndian.Uint64(data[8:16]) != 0 && data[17]>>4 != 2 {
		c.deliverESP(session, path, buffer)
		return
	} else if snapshot := session.snapshot.Load(); snapshot != nil {
		spi := binary.BigEndian.Uint32(data[:4])
		for _, association := range snapshot.inbound {
			if association.inboundSPI == spi {
				c.deliverESP(session, path, buffer)
				return
			}
		}
	}
	session.post(sessionEvent{kind: sessionEventIKE, buffer: buffer, path: path})
}

func (c *Client) deliverESP(session *ikeSession, path ikePath, buffer *buf.Buffer) {
	if buffer.Len() < espHeaderLength {
		buffer.Release()
		return
	}
	decrypted := session.receiveESP(buffer, path)
	if decrypted == nil {
		return
	}
	select {
	case c.incoming <- decrypted:
	default:
		decrypted.Release()
	}
}
