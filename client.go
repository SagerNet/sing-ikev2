package ikev2

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	clientReconnectInitialBackoff = time.Second
	clientReconnectMaximumBackoff = 60 * time.Second
	clientStableSessionDuration   = time.Minute
	clientIncomingQueueSize       = 512
	clientReadBatchSize           = 256
)

type Client struct {
	options                ClientOptions
	serverTrust            *certificateTrust
	certificateCredentials *tls.Certificate
	eapUsername            []byte
	eapPasswordHash        [16]byte
	incoming               chan *buf.Buffer
	outerFrontHeadroom     atomic.Int64
	outerRearHeadroom      atomic.Int64
	access                 sync.Mutex
	started                bool
	closed                 bool
	suspended              bool
	restartRequested       bool
	addressOffset          uint64
	terminalError          error
	lastError              error
	reconnectAt            time.Time
	stateChanged           chan struct{}
	cancel                 context.CancelFunc
	done                   chan struct{}
	current                *ikeSession
	configuringSession     atomic.Pointer[ikeSession]
	dataSession            atomic.Pointer[ikeSession]
	session                atomic.Pointer[ikeSession]
	runtime                sessionRuntime
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.Dialer == nil {
		options.Dialer = N.SystemDialer
	}
	if options.IncomingPacketHeadroom == nil {
		options.IncomingPacketHeadroom = func() int { return 0 }
	}
	if !options.Server.IsValid() {
		return nil, E.New("missing IKEv2 server")
	}
	if options.Server.Port == 0 {
		options.Server.Port = IKEPort
	}
	if options.NATTraversalPort == 0 {
		options.NATTraversalPort = NATTPort
	}
	if options.TCPPort == 0 {
		options.TCPPort = TCPPort
	}
	switch options.PostQuantum {
	case PostQuantumKeyExchangeDisabled, PostQuantumKeyExchangePreferred, PostQuantumKeyExchangeRequired:
	default:
		return nil, E.New("invalid post-quantum key exchange mode: ", string(options.PostQuantum))
	}
	authentication := options.Authentication
	usesPSK := len(authentication.PresharedKey) != 0
	usesEAP := authentication.Username != "" || authentication.Password != ""
	usesCertificate := len(authentication.Certificate) != 0 || len(authentication.Key) != 0
	methodCount := 0
	for _, used := range []bool{usesPSK, usesEAP, usesCertificate} {
		if used {
			methodCount++
		}
	}
	if methodCount != 1 {
		return nil, E.New("exactly one IKEv2 client authentication method must be configured")
	}
	if authentication.EAPTLS && !usesCertificate {
		return nil, E.New("EAP-TLS requires a client certificate and key")
	}
	if usesPSK && len(authentication.CertificateAuthority) != 0 {
		return nil, E.New("server certificate authority cannot be configured with pre-shared key authentication")
	}
	if !usesPSK && len(authentication.CertificateAuthority) == 0 && options.RootCAs == nil {
		return nil, E.New("server certificate authority or root CAs are required to verify the IKEv2 server certificate")
	}
	if usesEAP && (authentication.Username == "" || authentication.Password == "") {
		return nil, E.New("EAP-MSCHAPv2 username and password are required")
	}
	if usesCertificate && (len(authentication.Certificate) == 0 || len(authentication.Key) == 0) {
		return nil, E.New("client certificate and key must be configured together")
	}
	runtime, err := newSessionRuntime(options.Timing)
	if err != nil {
		return nil, E.Cause(err, "validate timing options")
	}
	client := &Client{
		options:      options,
		incoming:     make(chan *buf.Buffer, clientIncomingQueueSize),
		stateChanged: make(chan struct{}),
		runtime:      runtime,
	}
	client.raiseOuterHeadroom(N.CalculateFrontHeadroom(options.Dialer), N.CalculateRearHeadroom(options.Dialer))
	if usesPSK && options.LocalID == "" {
		keyID := make([]byte, 16)
		rand.Read(keyID)
		client.options.LocalID = "@#" + hex.EncodeToString(keyID)
	}
	if usesEAP {
		if !utf8.ValidString(authentication.Username) {
			return nil, E.New("EAP-MSCHAPv2 username is not valid UTF-8")
		}
		if len(authentication.Username) > eapMaximumIdentityLength {
			return nil, E.New("EAP-MSCHAPv2 username exceeds 256 bytes")
		}
		passwordHash, err := eapMSCHAPv2NTPasswordHash(authentication.Password)
		if err != nil {
			return nil, E.Cause(err, "hash EAP-MSCHAPv2 client password")
		}
		client.eapUsername = []byte(authentication.Username)
		client.eapPasswordHash = passwordHash
	}
	if !usesPSK {
		serverTrust, err := loadCertificateTrust(authentication.CertificateAuthority, options.RootCAs)
		if err != nil {
			return nil, E.Cause(err, "load server certificate authority")
		}
		client.serverTrust = serverTrust
	}
	if usesCertificate {
		credentials, err := loadCertificateCredentials(authentication.Certificate, authentication.Key, x509.ExtKeyUsageClientAuth)
		if err != nil {
			return nil, E.Cause(err, "load client certificate")
		}
		if authentication.EAPTLS && !certificatePermitsExtKeyUsage(credentials.Leaf, x509.ExtKeyUsageClientAuth) {
			return nil, E.New("EAP-TLS client certificate extended key usage does not permit TLS client authentication")
		}
		client.certificateCredentials = credentials
	}
	return client, nil
}

func (c *Client) Start() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return errClientClosed
	}
	if c.started {
		return nil
	}
	ctx, cancel := context.WithCancel(c.options.Context)
	c.cancel = cancel
	c.done = make(chan struct{})
	c.started = true
	go c.run(ctx)
	return nil
}

func (c *Client) Close() error {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return nil
	}
	c.closed = true
	c.stopCurrentSessionLocked()
	cancel := c.cancel
	done := c.done
	c.signalStateChangedLocked()
	c.access.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	c.drainIncoming()
	return nil
}

func (c *Client) FrontHeadroom() int {
	return PacketFrontHeadroom + int(c.outerFrontHeadroom.Load())
}

func (c *Client) RearHeadroom() int {
	return PacketRearHeadroom + int(c.outerRearHeadroom.Load())
}

func (c *Client) Ready() bool {
	return c.session.Load() != nil
}

func (c *Client) Suspended() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return c.suspended
}

func (c *Client) TerminalError() error {
	c.access.Lock()
	defer c.access.Unlock()
	return c.terminalError
}

func (c *Client) LastError() error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.terminalError != nil {
		return c.terminalError
	}
	return c.lastError
}

func (c *Client) WaitReady(ctx context.Context) error {
	for {
		c.access.Lock()
		terminalError := c.terminalError
		closed := c.closed
		stateChanged := c.stateChanged
		c.access.Unlock()
		if terminalError != nil {
			return terminalError
		}
		if closed {
			return errClientClosed
		}
		if c.Ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			lastError := c.LastError()
			if lastError == nil {
				return ctx.Err()
			}
			return E.Errors(ctx.Err(), E.Cause(lastError, "last IKEv2 session"))
		case <-stateChanged:
		}
	}
}

func (c *Client) Suspend() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.suspended || c.closed {
		return
	}
	c.suspended = true
	c.stopCurrentSessionLocked()
	c.session.Store(nil)
	c.dataSession.Store(nil)
	c.configuringSession.Store(nil)
	c.signalStateChangedLocked()
}

func (c *Client) Resume() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed || (!c.suspended && c.terminalError == nil) {
		return
	}
	c.suspended = false
	c.terminalError = nil
	c.lastError = nil
	c.restartRequested = true
	c.signalStateChangedLocked()
}

func (c *Client) RestartSession() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return
	}
	c.terminalError = nil
	c.lastError = nil
	c.restartRequested = true
	c.stopCurrentSessionLocked()
	c.session.Store(nil)
	c.dataSession.Store(nil)
	c.configuringSession.Store(nil)
	c.signalStateChangedLocked()
}

func (c *Client) UpdateNetwork() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.suspended || c.closed || c.terminalError != nil {
		return
	}
	if c.current != nil && c.session.Load() == c.current {
		c.current.networkChanged.Store(true)
		c.current.signal()
		return
	}
	c.restartRequested = true
	c.stopCurrentSessionLocked()
	c.signalStateChangedLocked()
}

func (c *Client) ReadDataPackets(ctx context.Context) ([]*buf.Buffer, error) {
	for {
		c.access.Lock()
		started := c.started
		closed := c.closed
		terminalError := c.terminalError
		stateChanged := c.stateChanged
		c.access.Unlock()
		if terminalError != nil {
			return nil, terminalError
		}
		if closed {
			return nil, errClientClosed
		}
		if !started {
			return nil, errClientNotStarted
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stateChanged:
		case buffer := <-c.incoming:
			buffers := make([]*buf.Buffer, 1, clientReadBatchSize)
			buffers[0] = buffer
			for len(buffers) < clientReadBatchSize {
				select {
				case buffer = <-c.incoming:
					buffers = append(buffers, buffer)
				default:
					return buffers, nil
				}
			}
			return buffers, nil
		}
	}
}

func (c *Client) WriteDataPackets(packets [][]byte) error {
	if len(packets) == 0 {
		return nil
	}
	session := c.dataSession.Load()
	if session == nil {
		session = c.configuringSession.Load()
	}
	if session == nil {
		return ErrClientNotReady
	}
	session.outboundAccess.Lock()
	defer session.outboundAccess.Unlock()
	snapshot := session.snapshot.Load()
	if snapshot == nil {
		return ErrClientNotReady
	}
	frontHeadroom := max(c.FrontHeadroom(), PacketFrontHeadroom+snapshot.path.outerFrontHeadroom())
	rearHeadroom := max(c.RearHeadroom(), PacketRearHeadroom+snapshot.path.outerRearHeadroom())
	sealed, path, err := session.sealOutbound(newOutboundBuffers(packets, frontHeadroom, rearHeadroom))
	if err != nil || len(sealed) == 0 {
		return err
	}
	err = path.writeESP(sealed)
	if err != nil {
		return E.Cause(err, "write ESP packets")
	}
	return nil
}

func (c *Client) WriteDataPacketBuffers(buffers []*buf.Buffer) error {
	if len(buffers) == 0 {
		return nil
	}
	session := c.dataSession.Load()
	if session == nil {
		buf.ReleaseMulti(buffers)
		return ErrClientNotReady
	}
	session.outboundAccess.Lock()
	defer session.outboundAccess.Unlock()
	sealed, path, err := session.sealOutbound(buffers)
	if err != nil || len(sealed) == 0 {
		return err
	}
	err = path.writeESP(sealed)
	if err != nil {
		return E.Cause(err, "write ESP packets")
	}
	return nil
}

func (c *Client) raiseOuterHeadroom(frontHeadroom int, rearHeadroom int) {
	for {
		current := c.outerFrontHeadroom.Load()
		if int64(frontHeadroom) <= current || c.outerFrontHeadroom.CompareAndSwap(current, int64(frontHeadroom)) {
			break
		}
	}
	for {
		current := c.outerRearHeadroom.Load()
		if int64(rearHeadroom) <= current || c.outerRearHeadroom.CompareAndSwap(current, int64(rearHeadroom)) {
			break
		}
	}
}

func newOutboundBuffers(packets [][]byte, frontHeadroom int, rearHeadroom int) []*buf.Buffer {
	return common.Map(packets, func(packet []byte) *buf.Buffer {
		buffer := buf.NewSize(frontHeadroom + len(packet) + rearHeadroom)
		buffer.Advance(frontHeadroom)
		common.Must1(buffer.Write(packet))
		return buffer
	})
}

func (c *Client) stopCurrentSessionLocked() {
	if c.current != nil {
		c.current.interrupt()
	}
}

func (c *Client) signalStateChangedLocked() {
	close(c.stateChanged)
	c.stateChanged = make(chan struct{})
}

func (c *Client) run(ctx context.Context) {
	defer close(c.done)
	stopParent := context.AfterFunc(ctx, func() {
		c.access.Lock()
		c.stopCurrentSessionLocked()
		c.access.Unlock()
	})
	defer stopParent()
	backoff := clientReconnectInitialBackoff
	for {
		c.access.Lock()
		if c.restartRequested {
			c.restartRequested = false
			backoff = clientReconnectInitialBackoff
			c.reconnectAt = time.Time{}
		}
		delay := time.Until(c.reconnectAt)
		if c.suspended || c.terminalError != nil || delay > 0 {
			var reconnectTimer <-chan time.Time
			if !c.suspended && c.terminalError == nil && delay > 0 {
				reconnectTimer = time.After(delay)
			}
			stateChanged := c.stateChanged
			c.access.Unlock()
			select {
			case <-ctx.Done():
				c.finish(ctx.Err())
				return
			case <-stateChanged:
			case <-reconnectTimer:
			}
			continue
		}
		c.reconnectAt = time.Time{}
		attemptOffset := c.addressOffset
		sessionContext, cancelSession := context.WithCancel(context.WithoutCancel(ctx))
		transportContext, cancelTransport := context.WithCancel(context.WithoutCancel(ctx))
		session := newIKESession(sessionContext, c.options.Logger, c.options.PostQuantum, c.runtime)
		session.client = c
		session.cancel = cancelSession
		session.transportCtx = transportContext
		session.cancelTransport = cancelTransport
		c.current = session
		c.access.Unlock()
		if ctx.Err() != nil {
			cancelSession()
			cancelTransport()
			c.finish(ctx.Err())
			return
		}
		startedAt := time.Now()
		established, err := c.runSession(session, attemptOffset)
		restarted := sessionContext.Err() != nil
		cancelSession()
		cancelTransport()
		session.closePaths()
		if established && time.Since(startedAt) >= clientStableSessionDuration {
			backoff = clientReconnectInitialBackoff
		}
		terminal := !restarted && ctx.Err() == nil && !established && E.IsMulti(err, ErrClientAuthenticationFailed)
		retry := !restarted && ctx.Err() == nil && !terminal && !E.IsMulti(err, errNetworkChanged)
		c.access.Lock()
		c.current = nil
		if !established || retry || E.IsMulti(err, errNetworkChanged) {
			c.addressOffset++
		}
		if !restarted && ctx.Err() == nil {
			c.lastError = err
			if terminal && !c.closed && c.terminalError == nil {
				c.terminalError = err
			}
		}
		if retry {
			c.reconnectAt = time.Now().Add(backoff)
		}
		c.signalStateChangedLocked()
		c.access.Unlock()
		c.drainIncoming()
		if ctx.Err() != nil {
			c.finish(ctx.Err())
			return
		}
		if terminal {
			c.options.Logger.ErrorContext(ctx, "IKEv2 client failed permanently: ", err)
			continue
		}
		if retry {
			c.options.Logger.ErrorContext(ctx, "IKEv2 client session ended, reconnecting in ", backoff, ": ", err)
			backoff = min(backoff*2, clientReconnectMaximumBackoff)
		}
	}
}

func (c *Client) finish(err error) {
	c.access.Lock()
	c.session.Store(nil)
	c.dataSession.Store(nil)
	c.configuringSession.Store(nil)
	if !c.closed && c.terminalError == nil {
		c.terminalError = err
		c.signalStateChangedLocked()
	}
	c.access.Unlock()
}

func (c *Client) drainIncoming() {
	for {
		select {
		case buffer := <-c.incoming:
			buffer.Release()
		default:
			return
		}
	}
}

func (c *Client) runSession(session *ikeSession, attemptOffset uint64) (bool, error) {
	configuration, err := c.establish(session, attemptOffset)
	if err != nil {
		return false, err
	}
	session.handshakeEstablished.Store(true)
	session.publish()
	c.access.Lock()
	if session.ctx.Err() != nil || c.suspended || c.closed || c.current != session {
		c.access.Unlock()
		session.snapshot.Store(nil)
		c.drainIncoming()
		session.sendDelete()
		if session.ctx.Err() != nil {
			return false, session.ctx.Err()
		}
		return false, errClientClosed
	}
	c.configuringSession.Store(session)
	c.access.Unlock()
	if c.options.OnTunnelConfiguration != nil {
		err = c.options.OnTunnelConfiguration(configuration)
		if err != nil {
			c.access.Lock()
			c.configuringSession.CompareAndSwap(session, nil)
			c.access.Unlock()
			session.snapshot.Store(nil)
			c.drainIncoming()
			session.sendDelete()
			return false, E.Cause1(errTunnelConfigurationFailed, err)
		}
	}
	c.access.Lock()
	c.configuringSession.CompareAndSwap(session, nil)
	if session.ctx.Err() != nil || c.suspended || c.closed || c.current != session {
		c.access.Unlock()
		session.snapshot.Store(nil)
		c.drainIncoming()
		session.sendDelete()
		if session.ctx.Err() != nil {
			return false, session.ctx.Err()
		}
		return false, errClientClosed
	}
	c.dataSession.Store(session)
	c.session.Store(session)
	c.lastError = nil
	c.signalStateChangedLocked()
	c.access.Unlock()
	c.options.Logger.InfoContext(session.ctx, "tunnel established to ", session.path.peerAddress(), ", assigned ", strings.Join(common.Map(configuration.Addresses, netip.Prefix.String), " "))
	err = session.runEstablished()
	c.access.Lock()
	c.session.CompareAndSwap(session, nil)
	c.dataSession.CompareAndSwap(session, nil)
	c.configuringSession.CompareAndSwap(session, nil)
	c.access.Unlock()
	if !E.IsMulti(err, errPeerClosed, errRetransmissionExhausted) {
		session.sendDelete()
	}
	return true, err
}

func (s *ikeSession) closePaths() {
	s.closeSAs()
	s.dialWait.Wait()
	for _, event := range s.inbox.close() {
		event.release()
		if event.kind == sessionEventPathDialed && event.path != nil {
			event.path.close()
		}
	}
	if s.candidatePath != nil {
		s.candidatePath.close()
	}
	if s.path != nil {
		s.path.close()
	}
}
