package ikev2

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	serverHalfOpenLimit         = 1024
	serverSourceHalfOpenLimit   = 32
	serverHalfOpenTimeout       = 30 * time.Second
	serverTCPPrefixTimeout      = 10 * time.Second
	serverTCPIdleTimeout        = 5 * time.Minute
	serverTCPUnboundLimit       = 256
	serverIncomingQueueSize     = 512
	serverReadBatchSize         = 256
	serverReadRetryMinimumDelay = 5 * time.Millisecond
	serverReadRetryMaximumDelay = 1 * time.Second
	serverRejectLogInterval     = 10 * time.Second
)

type serverHalfOpenKey struct {
	initiatorSPI uint64
	peer         netip.AddrPort
}

type Server struct {
	options                ServerOptions
	transport              ServerTransportOptions
	ctx                    context.Context
	cancel                 context.CancelFunc
	localIdentity          *identificationPayload
	certificateCredentials *tls.Certificate
	clientTrust            *certificateTrust
	passwordHashes         map[string][16]byte
	eapTLSConfiguration    *tls.Config
	pool                   *serverAddressPool
	cookies                cookieSecret
	rejectLoggedAt         atomic.Int64
	listeners              []*serverPacketListener
	outerFrontHeadroom     atomic.Int64
	outerRearHeadroom      atomic.Int64
	incoming               chan *buf.Buffer
	lifecycleAccess        sync.Mutex
	started                atomic.Bool
	closed                 bool
	sessionWait            sync.WaitGroup
	readerWait             sync.WaitGroup
	sessionAccess          sync.RWMutex
	displacementChanged    chan struct{}
	ikeSessions            map[uint64]*ikeSession
	childSessions          map[uint32]*ikeSession
	halfOpen               map[serverHalfOpenKey]*ikeSession
	halfOpenBySource       map[netip.Prefix][]*ikeSession
	sessions               map[*ikeSession]struct{}
	tcpConnections         map[*tcpPath]struct{}
	tcpUnbound             int
	runtime                sessionRuntime
}

func NewServer(options ServerOptions) (*Server, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.IncomingPacketHeadroom == nil {
		options.IncomingPacketHeadroom = func() int { return 0 }
	}
	if options.NewOutboundQueue == nil {
		return nil, E.New("missing outbound queue constructor")
	}
	switch options.PostQuantum {
	case PostQuantumKeyExchangeDisabled, PostQuantumKeyExchangePreferred, PostQuantumKeyExchangeRequired:
	default:
		return nil, E.New("invalid post-quantum key exchange mode: ", string(options.PostQuantum))
	}
	certificateSet := len(options.Certificate) != 0
	usersSet := len(options.Users) != 0
	if certificateSet != (len(options.Key) != 0) {
		return nil, E.New("server certificate and key must be configured together")
	}
	if usersSet && !certificateSet {
		return nil, E.New("EAP-MSCHAPv2 users require a server certificate")
	}
	if options.EAPTLS && usersSet {
		return nil, E.New("EAP-MSCHAPv2 users and EAP-TLS cannot be configured together")
	}
	if options.EAPTLS && len(options.ClientCA) == 0 {
		return nil, E.New("EAP-TLS requires a client certificate authority")
	}
	if len(options.PresharedKey) == 0 && len(options.ClientCA) == 0 && !usersSet {
		return nil, E.New("missing client authentication: pre-shared key, users, or client certificate authority")
	}
	if len(options.ClientCA) != 0 && !certificateSet {
		return nil, E.New("client certificate authentication requires a server certificate")
	}
	runtime, err := newSessionRuntime(options.Timing)
	if err != nil {
		return nil, E.Cause(err, "validate timing options")
	}
	server := &Server{
		incoming:            make(chan *buf.Buffer, serverIncomingQueueSize),
		displacementChanged: make(chan struct{}),
		ikeSessions:         make(map[uint64]*ikeSession),
		childSessions:       make(map[uint32]*ikeSession),
		halfOpen:            make(map[serverHalfOpenKey]*ikeSession),
		halfOpenBySource:    make(map[netip.Prefix][]*ikeSession),
		sessions:            make(map[*ikeSession]struct{}),
		tcpConnections:      make(map[*tcpPath]struct{}),
		runtime:             runtime,
	}
	if certificateSet {
		server.certificateCredentials, err = loadCertificateCredentials(options.Certificate, options.Key, x509.ExtKeyUsageServerAuth)
		if err != nil {
			return nil, E.Cause(err, "load server certificate")
		}
		if options.EAPTLS && !certificatePermitsExtKeyUsage(server.certificateCredentials.Leaf, x509.ExtKeyUsageServerAuth) {
			return nil, E.New("EAP-TLS server certificate extended key usage does not permit TLS server authentication")
		}
		server.localIdentity, err = buildCertificateLocalIdentity(server.certificateCredentials.Leaf, options.LocalID, payloadTypeIdentificationResponder)
		if err != nil {
			return nil, E.Cause(err, "derive server identity from certificate")
		}
	} else if options.LocalID != "" {
		server.localIdentity, err = buildIdentificationPayload(payloadTypeIdentificationResponder, options.LocalID, netip.Addr{})
		if err != nil {
			return nil, E.Cause(err, "parse local ID")
		}
	}
	server.clientTrust, err = loadCertificateTrust(options.ClientCA, nil)
	if err != nil {
		return nil, E.Cause(err, "load client certificate authority")
	}
	server.pool, err = newServerAddressPool(options.AddressPools, options.LocalAddress)
	if err != nil {
		return nil, err
	}
	routes := make([]netip.Prefix, len(options.Routes))
	for routeIndex, configured := range options.Routes {
		routes[routeIndex], err = normalizeIPPrefix(configured)
		if err != nil {
			return nil, E.Cause(err, "parse route ", configured)
		}
		if routes[routeIndex] != routes[routeIndex].Masked() {
			return nil, E.New("route ", configured, " is not a masked prefix")
		}
	}
	if len(routes) == 0 {
		for _, family := range []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")} {
			for _, pool := range server.pool.ranges {
				if pool.start.Is4() == family.Addr().Is4() {
					routes = append(routes, family)
					break
				}
			}
		}
	}
	dnsServers := make([]netip.Addr, len(options.DNS))
	for dnsIndex, configured := range options.DNS {
		dnsServers[dnsIndex] = configured.Unmap()
		if !dnsServers[dnsIndex].IsValid() {
			return nil, E.New("invalid DNS server at index ", dnsIndex)
		}
	}
	searchDomains := make([]string, len(options.SearchDomains))
	for domainIndex, configured := range options.SearchDomains {
		searchDomains[domainIndex], err = normalizeDNSDomain([]byte(configured))
		if err != nil {
			return nil, E.Cause(err, "parse search domain ", configured)
		}
	}
	if len(searchDomains) > 0 && len(dnsServers) == 0 {
		return nil, E.New("search domains require DNS servers")
	}
	if usersSet {
		server.passwordHashes = make(map[string][16]byte, len(options.Users))
		for userIndex, user := range options.Users {
			if user.Username == "" || user.Password == "" {
				return nil, E.New("user at index ", userIndex, " has an empty username or password")
			}
			if !utf8.ValidString(user.Username) || len(user.Username) > eapMaximumIdentityLength {
				return nil, E.New("username ", user.Username, " is not valid UTF-8 or exceeds 256 bytes")
			}
			if _, loaded := server.passwordHashes[user.Username]; loaded {
				return nil, E.New("duplicate username ", user.Username)
			}
			server.passwordHashes[user.Username], err = eapMSCHAPv2NTPasswordHash(user.Password)
			if err != nil {
				return nil, E.Cause(err, "hash password of user ", user.Username)
			}
		}
	}
	if options.EAPTLS {
		server.eapTLSConfiguration = &tls.Config{
			Certificates:           []tls.Certificate{*server.certificateCredentials},
			ClientAuth:             tls.RequireAndVerifyClientCert,
			ClientCAs:              server.clientTrust.roots,
			MinVersion:             tls.VersionTLS12,
			SessionTicketsDisabled: true,
			Time:                   options.Time,
			VerifyConnection: func(state tls.ConnectionState) error {
				if !certificateChainsUseStrongKeys(state.VerifiedChains) {
					return E.New("EAP-TLS client certificate chain uses a weak or unsupported public key")
				}
				return nil
			},
		}
	}
	options.Routes = routes
	options.DNS = dnsServers
	options.SearchDomains = searchDomains
	server.options = options
	server.ctx, server.cancel = context.WithCancel(options.Context)
	return server, nil
}

func (s *Server) Start(transport ServerTransportOptions) error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.closed {
		return ErrServerClosed
	}
	if s.started.Load() {
		return nil
	}
	if len(transport.PacketConns) == 0 && transport.TCPListener == nil {
		return E.New("missing packet connection or TCP listener")
	}
	for _, packetConn := range transport.PacketConns {
		if packetConn.Conn == nil {
			return E.New("nil packet connection")
		}
	}
	if s.localIdentity == nil {
		var listenAddress M.Socksaddr
		if len(transport.PacketConns) != 0 {
			listenAddress = M.SocksaddrFromNet(transport.PacketConns[0].Conn.LocalAddr()).Unwrap()
		} else {
			listenAddress = M.SocksaddrFromNet(transport.TCPListener.Addr()).Unwrap()
		}
		if !listenAddress.Addr.IsValid() || listenAddress.Addr.IsUnspecified() {
			return E.New("local ID is required when listening on an unspecified address")
		}
		localIdentity, err := buildIdentificationPayload(payloadTypeIdentificationResponder, "", listenAddress.Addr)
		if err != nil {
			return E.Cause(err, "derive server identity from listen address")
		}
		s.localIdentity = localIdentity
	}
	s.transport = transport
	var frontHeadroom, rearHeadroom int
	for _, packetConn := range transport.PacketConns {
		conn := bufio.NewPacketConn(packetConn.Conn)
		writer := bufio.NewPacketBatchWriter(conn)
		listenSocksaddr := M.SocksaddrFromNet(packetConn.Conn.LocalAddr()).Unwrap()
		listener := &serverPacketListener{
			conn:          conn,
			writer:        writer,
			frontHeadroom: max(N.CalculateFrontHeadroom(packetConn.Conn), N.CalculateFrontHeadroom(writer)),
			rearHeadroom:  max(N.CalculateRearHeadroom(packetConn.Conn), N.CalculateRearHeadroom(writer)),
			readOverhead:  N.CalculateReaderOverhead(conn),
			listenAddress: listenSocksaddr.AddrPort(),
			natTraversal:  packetConn.NATTraversal,
		}
		udpConn, isUDPConn := packetConn.Conn.(*net.UDPConn)
		if isUDPConn && listenSocksaddr.Addr.IsUnspecified() && enablePacketDestination(udpConn) {
			listener.udpConn = udpConn
			listener.sourceWriter = newUDPPacketSourceWriter(udpConn)
			listener.frontHeadroom = 0
			listener.rearHeadroom = 0
			listener.readOverhead = 0
		}
		frontHeadroom = max(frontHeadroom, listener.frontHeadroom)
		rearHeadroom = max(rearHeadroom, listener.rearHeadroom)
		s.listeners = append(s.listeners, listener)
	}
	if transport.TCPListener != nil {
		frontHeadroom = max(frontHeadroom, N.CalculateFrontHeadroom(transport.TCPListener))
		rearHeadroom = max(rearHeadroom, N.CalculateRearHeadroom(transport.TCPListener))
	}
	s.outerFrontHeadroom.Store(int64(frontHeadroom))
	s.outerRearHeadroom.Store(int64(rearHeadroom))
	s.started.Store(true)
	for _, listener := range s.listeners {
		s.readerWait.Add(1)
		go s.readPacketConn(listener)
	}
	if transport.TCPListener != nil {
		s.readerWait.Add(1)
		go s.acceptTCP()
	}
	return nil
}

func (s *Server) Close() error {
	s.lifecycleAccess.Lock()
	if s.closed {
		s.lifecycleAccess.Unlock()
		return nil
	}
	s.closed = true
	s.lifecycleAccess.Unlock()
	s.sessionAccess.Lock()
	s.cancel()
	s.signalDisplacementChangedLocked()
	s.sessionAccess.Unlock()
	s.sessionWait.Wait()
	var closeError error
	for _, packetConn := range s.transport.PacketConns {
		closeError = E.Errors(closeError, packetConn.Conn.Close())
	}
	if s.transport.TCPListener != nil {
		closeError = E.Errors(closeError, s.transport.TCPListener.Close())
	}
	s.sessionAccess.Lock()
	for connection := range s.tcpConnections {
		connection.close()
	}
	s.sessionAccess.Unlock()
	s.readerWait.Wait()
	for {
		select {
		case buffer := <-s.incoming:
			buffer.Release()
		default:
			return closeError
		}
	}
}

func (s *Server) FrontHeadroom() int {
	return PacketFrontHeadroom + int(s.outerFrontHeadroom.Load())
}

func (s *Server) RearHeadroom() int {
	return PacketRearHeadroom + int(s.outerRearHeadroom.Load())
}

func sourcePrefix(address netip.Addr) netip.Prefix {
	if !address.IsValid() {
		return netip.Prefix{}
	}
	if address.Is4() {
		return netip.PrefixFrom(address, 32)
	}
	return common.Must1(address.Prefix(64))
}

func (s *Server) additionalAddressNotifications(currentPath ikePath) []payloadBody {
	udpPath, isUDP := currentPath.(*serverUDPPath)
	if !isUDP || !udpPath.listener.natTraversal {
		return nil
	}
	currentLocal := currentPath.localAddress()
	port := udpPath.listener.listenAddress.Port()
	if port == 0 {
		return nil
	}
	var addresses []netip.Addr
	for _, listener := range s.listeners {
		if !listener.natTraversal || listener.listenAddress.Port() != port {
			continue
		}
		address := listener.listenAddress.Addr().Unmap()
		if !address.IsValid() || address.IsUnspecified() || address == currentLocal.Addr() {
			continue
		}
		if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	var notifications []payloadBody
	for _, address := range addresses {
		if address.Is4() {
			raw := address.As4()
			notifications = append(notifications, &notifyPayload{
				notificationType: notificationTypeAdditionalIPv4Address,
				data:             slices.Clone(raw[:]),
			})
		} else {
			raw := address.As16()
			notifications = append(notifications, &notifyPayload{
				notificationType: notificationTypeAdditionalIPv6Address,
				data:             slices.Clone(raw[:]),
			})
		}
	}
	return notifications
}

func (s *Server) readPacketConn(listener *serverPacketListener) {
	defer s.readerWait.Done()
	if listener.udpConn != nil {
		s.readUDPWithDestination(listener)
		return
	}
	var retryDelay time.Duration
	waiter, created := bufio.CreatePacketBatchReadWaiter(listener.conn)
	if created {
		options := udpReadWaitOptions(s.options.IncomingPacketHeadroom(), s.options.MTU, listener.readOverhead)
		needCopy := waiter.InitializeReadWaiter(options)
		for {
			currentOptions := udpReadWaitOptions(s.options.IncomingPacketHeadroom(), s.options.MTU, listener.readOverhead)
			if currentOptions != options {
				options = currentOptions
				needCopy = waiter.InitializeReadWaiter(options)
			}
			buffers, sources, err := waiter.WaitReadPackets()
			if err != nil {
				if !s.waitReadRetry("read IKEv2 UDP transport", err, &retryDelay) {
					return
				}
				continue
			}
			retryDelay = 0
			for i, buffer := range buffers {
				if needCopy {
					buffer = options.Copy(buffer)
				}
				s.handleDatagram(listener, buffer, sources[i], packetSource{})
			}
		}
	}
	for {
		options := udpReadWaitOptions(s.options.IncomingPacketHeadroom(), s.options.MTU, listener.readOverhead)
		buffer := options.NewPacketBuffer()
		source, err := listener.conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			if !s.waitReadRetry("read IKEv2 UDP transport", err, &retryDelay) {
				return
			}
			continue
		}
		retryDelay = 0
		s.handleDatagram(listener, buffer, source, packetSource{})
	}
}

func (s *Server) waitReadRetry(operation string, err error, retryDelay *time.Duration) bool {
	if s.ctx.Err() != nil {
		return false
	}
	if E.IsClosed(err) || E.IsMulti(err, context.Canceled) {
		s.options.Logger.ErrorContext(s.ctx, operation, ": ", err)
		return false
	}
	*retryDelay = min(max(*retryDelay*2, serverReadRetryMinimumDelay), serverReadRetryMaximumDelay)
	s.options.Logger.WarnContext(s.ctx, operation, ": ", err, ", retrying in ", *retryDelay)
	timer := time.NewTimer(*retryDelay)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (s *Server) handleDatagram(listener *serverPacketListener, buffer *buf.Buffer, source M.Socksaddr, local packetSource) {
	route := udpPacketRoute{listener: listener, peer: source.Unwrap().AddrPort(), local: local}
	data := buffer.Bytes()
	if listener.natTraversal {
		if len(data) == 1 && data[0] == 0xff {
			buffer.Release()
			return
		}
		if len(data) < nonESPMarkerLength || binary.BigEndian.Uint32(data) != 0 {
			s.handleUDPESP(buffer, route)
			return
		}
		buffer.Advance(nonESPMarkerLength)
	}
	s.dispatchIKE(buffer, route.toPath())
}

func (s *Server) handleUDPESP(buffer *buf.Buffer, route udpPacketRoute) {
	if buffer.Len() < espHeaderLength {
		buffer.Release()
		return
	}
	s.sessionAccess.RLock()
	session := s.childSessions[binary.BigEndian.Uint32(buffer.Bytes())]
	s.sessionAccess.RUnlock()
	if session == nil {
		buffer.Release()
		return
	}
	decrypted := session.receiveUDPESP(buffer, route)
	if decrypted == nil {
		return
	}
	select {
	case s.incoming <- decrypted:
	default:
		decrypted.Release()
	}
}

func (s *Server) handleTCPESP(buffer *buf.Buffer, path ikePath) {
	if buffer.Len() < espHeaderLength {
		buffer.Release()
		return
	}
	s.sessionAccess.RLock()
	session := s.childSessions[binary.BigEndian.Uint32(buffer.Bytes())]
	s.sessionAccess.RUnlock()
	if session == nil {
		buffer.Release()
		return
	}
	decrypted := session.receiveESP(buffer, path)
	if decrypted == nil {
		return
	}
	select {
	case s.incoming <- decrypted:
	default:
		decrypted.Release()
	}
}

func (s *Server) dispatchIKE(buffer *buf.Buffer, path ikePath) {
	packet := buffer.Bytes()
	header, err := parseIKEHeader(packet)
	if err != nil {
		buffer.Release()
		s.options.Logger.DebugContext(s.ctx, "discard invalid IKE message from ", path.peerAddress(), ": ", err)
		return
	}
	if header.exchangeType == exchangeTypeIKESAInit && header.flags&ikeFlagResponse == 0 {
		s.handleInitialPacket(buffer, header, path)
		return
	}
	localSPI := header.initiatorSPI
	if header.flags&ikeFlagInitiator != 0 {
		localSPI = header.responderSPI
	}
	s.sessionAccess.RLock()
	session := s.ikeSessions[localSPI]
	s.sessionAccess.RUnlock()
	if session == nil {
		buffer.Release()
		return
	}
	session.post(sessionEvent{kind: sessionEventIKE, buffer: buffer, path: path})
}

func (s *Server) acceptTCP() {
	defer s.readerWait.Done()
	var retryDelay time.Duration
	for {
		conn, err := s.transport.TCPListener.Accept()
		if err != nil {
			if !s.waitReadRetry("accept IKEv2 TCP connection", err, &retryDelay) {
				return
			}
			continue
		}
		retryDelay = 0
		path := newTCPPath(conn, M.Socksaddr{}, s.runtime.requestTimeout)
		if path.frontHeadroom > int(s.outerFrontHeadroom.Load()) || path.rearHeadroom > int(s.outerRearHeadroom.Load()) {
			path.close()
			s.options.Logger.WarnContext(s.ctx, "reject IKE TCP stream from ", path.peer, ": connection headroom exceeds listener headroom contract")
			continue
		}
		s.sessionAccess.Lock()
		if s.ctx.Err() != nil {
			s.sessionAccess.Unlock()
			path.close()
			return
		}
		if s.tcpUnbound >= serverTCPUnboundLimit {
			s.sessionAccess.Unlock()
			path.close()
			s.options.Logger.DebugContext(s.ctx, "reject IKE TCP stream from ", path.peer, ": too many unauthenticated streams")
			continue
		}
		s.tcpConnections[path] = struct{}{}
		s.tcpUnbound++
		s.sessionAccess.Unlock()
		s.readerWait.Add(1)
		go s.serveTCP(path)
	}
}

func (s *Server) attachPath(session *ikeSession, path ikePath) {
	tcp, isTCP := path.(*tcpPath)
	if !isTCP {
		return
	}
	s.sessionAccess.Lock()
	if tcp.sessions == nil {
		tcp.sessions = make(map[*ikeSession]struct{})
	}
	tcp.sessions[session] = struct{}{}
	if !tcp.bound.Swap(true) {
		s.tcpUnbound--
	}
	s.sessionAccess.Unlock()
}

func (s *Server) detachPath(session *ikeSession, path ikePath) {
	tcp, isTCP := path.(*tcpPath)
	if !isTCP {
		return
	}
	s.sessionAccess.Lock()
	delete(tcp.sessions, session)
	unused := len(tcp.sessions) == 0
	s.sessionAccess.Unlock()
	if unused {
		tcp.close()
	}
}

func (s *Server) serveTCP(path *tcpPath) {
	defer s.readerWait.Done()
	var err error
	unboundTimer := time.AfterFunc(serverHalfOpenTimeout, func() {
		if !path.bound.Load() {
			path.close()
		}
	})
	defer func() {
		unboundTimer.Stop()
		var boundSessions []*ikeSession
		s.sessionAccess.Lock()
		delete(s.tcpConnections, path)
		if !path.bound.Swap(true) {
			s.tcpUnbound--
		}
		for session := range path.sessions {
			boundSessions = append(boundSessions, session)
		}
		s.sessionAccess.Unlock()
		path.close()
		if err == nil {
			err = io.EOF
		}
		for _, session := range boundSessions {
			session.inbox.push(sessionEvent{kind: sessionEventPathFailed, path: path, err: err})
		}
	}()
	err = path.conn.SetReadDeadline(time.Now().Add(serverTCPPrefixTimeout))
	if err != nil {
		return
	}
	validPrefix, prefixErr := path.readStreamPrefix()
	if prefixErr != nil || !validPrefix {
		err = prefixErr
		s.options.Logger.DebugContext(s.ctx, "discard IKE TCP stream without a valid prefix from ", path.peerAddress())
		return
	}
	idleTimeout := max(serverTCPIdleTimeout, s.runtime.dpdInterval+s.runtime.requestTimeout)
	for {
		err = path.conn.SetReadDeadline(time.Now().Add(idleTimeout))
		if err != nil {
			return
		}
		var buffer *buf.Buffer
		buffer, err = path.readFrame(s.options.IncomingPacketHeadroom)
		if err != nil {
			return
		}
		data := buffer.Bytes()
		if len(data) < nonESPMarkerLength || binary.BigEndian.Uint32(data) != 0 {
			s.handleTCPESP(buffer, path)
			continue
		}
		buffer.Advance(nonESPMarkerLength)
		s.dispatchIKE(buffer, path)
	}
}

func (s *Server) signalDisplacementChangedLocked() {
	close(s.displacementChanged)
	s.displacementChanged = make(chan struct{})
}

func (s *Server) releaseSession(session *ikeSession) {
	responder := session.responder
	if len(responder.addresses) != 0 {
		queue := s.pool.release(responder.addresses)
		responder.addresses = nil
		if queue != nil {
			queue.Close()
		}
	}
	s.sessionAccess.Lock()
	for spi := range session.serverIKESPIs {
		delete(s.ikeSessions, spi)
	}
	clear(session.serverIKESPIs)
	for spi := range session.serverChildSPIs {
		delete(s.childSessions, spi)
	}
	clear(session.serverChildSPIs)
	s.removeHalfOpenLocked(session)
	delete(s.sessions, session)
	session.displacementPending.Store(false)
	s.signalDisplacementChangedLocked()
	s.sessionAccess.Unlock()
}

func (s *Server) removeHalfOpenLocked(session *ikeSession) {
	key := session.responder.halfOpenKey
	if s.halfOpen[key] != session {
		return
	}
	delete(s.halfOpen, key)
	source := sourcePrefix(key.peer.Addr())
	sourceSessions := s.halfOpenBySource[source]
	index := slices.Index(sourceSessions, session)
	if index >= 0 {
		sourceSessions = slices.Delete(sourceSessions, index, index+1)
		if len(sourceSessions) == 0 {
			delete(s.halfOpenBySource, source)
		} else {
			s.halfOpenBySource[source] = sourceSessions
		}
	}
}
