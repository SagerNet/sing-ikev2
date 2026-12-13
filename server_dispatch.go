package ikev2

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
)

const (
	cookieSecretRotation          = 2 * time.Minute
	cookieHalfOpenThreshold       = 30
	cookieSourceHalfOpenThreshold = 3
)

type cookieSecret struct {
	access    sync.Mutex
	current   [32]byte
	previous  [32]byte
	version   uint8
	rotatedAt time.Time
}

func (c *cookieSecret) secrets() (uint8, [32]byte, [32]byte) {
	c.access.Lock()
	defer c.access.Unlock()
	now := time.Now()
	if c.rotatedAt.IsZero() {
		rand.Read(c.current[:])
	}
	if c.rotatedAt.IsZero() || now.Sub(c.rotatedAt) >= cookieSecretRotation {
		c.previous = c.current
		rand.Read(c.current[:])
		c.version++
		c.rotatedAt = now
	}
	return c.version, c.current, c.previous
}

func cookieTag(secret [32]byte, nonce []byte, source netip.Addr, initiatorSPI uint64) []byte {
	authenticator := hmac.New(sha256.New, secret[:])
	authenticator.Write(nonce)
	authenticator.Write(source.AsSlice())
	authenticator.Write(binary.BigEndian.AppendUint64(nil, initiatorSPI))
	return authenticator.Sum(nil)
}

func (c *cookieSecret) generate(nonce []byte, source netip.Addr, initiatorSPI uint64) []byte {
	version, current, _ := c.secrets()
	return append([]byte{version}, cookieTag(current, nonce, source, initiatorSPI)...)
}

func (c *cookieSecret) verify(cookie []byte, nonce []byte, source netip.Addr, initiatorSPI uint64) bool {
	if len(cookie) != 1+sha256.Size {
		return false
	}
	version, current, previous := c.secrets()
	secret := current
	if cookie[0] == version-1 {
		secret = previous
	} else if cookie[0] != version {
		return false
	}
	return hmac.Equal(cookie[1:], cookieTag(secret, nonce, source, initiatorSPI))
}

type serverHalfOpenKey struct {
	initiatorSPI uint64
	peer         netip.AddrPort
}

func bindServerTCPPath(ref pathRef, peer *serverPeer) {
	if tcp, isTCP := ref.direct.(*tcpPath); isTCP {
		tcp.serverPeer.Store(peer)
	}
}

func (s *Server) receiveIKE(ref pathRef, buffer *buf.Buffer) {
	header, err := parseIKEHeader(buffer.Bytes())
	if err != nil {
		buffer.Release()
		s.logger.TraceContext(s.ctx, "discard IKE packet: ", err)
		return
	}
	if header.exchangeType == exchangeTypeIKESAInit {
		if header.flags&ikeFlagResponse == 0 {
			s.receiveInit(ref, buffer, header)
		} else {
			buffer.Release()
		}
		return
	}
	localSPI := header.initiatorSPI
	if header.flags&ikeFlagInitiator != 0 {
		localSPI = header.responderSPI
	}
	s.dispatchAccess.RLock()
	peer := s.ikeSPIs[localSPI]
	s.dispatchAccess.RUnlock()
	if peer == nil {
		buffer.Release()
		return
	}
	bindServerTCPPath(ref, peer)
	peer.receiveIKE(ref, buffer)
}

func (s *Server) receiveESP(ref pathRef, buffer *buf.Buffer) {
	s.dispatchAccess.RLock()
	peer := s.childSPIs[binary.BigEndian.Uint32(buffer.Bytes())]
	s.dispatchAccess.RUnlock()
	if peer == nil {
		buffer.Release()
		return
	}
	session := peer.peer.Load()
	if session == nil {
		buffer.Release()
		return
	}
	bindServerTCPPath(ref, peer)
	if session.openESP(ref, buffer) {
		s.incoming.push(ServerDataBuffer{Buffer: buffer, Username: peer.username})
	}
}

func (s *Server) pathFailed(path ikePath, err error) {
	if tcp, isTCP := path.(*tcpPath); isTCP {
		if peer := tcp.serverPeer.Load(); peer != nil {
			peer.pathFailed(path, err)
		}
	}
}

func (s *Server) receiveInit(ref pathRef, buffer *buf.Buffer, header ikeHeader) {
	path := ref.path()
	source := path.traits().peer
	key := serverHalfOpenKey{initiatorSPI: header.initiatorSPI, peer: source}
	s.peerAccess.Lock()
	peer := s.halfOpen[key]
	halfOpen := len(s.halfOpen)
	sourceHalfOpen := s.halfOpenSources[source.Addr()]
	s.peerAccess.Unlock()
	if peer != nil {
		bindServerTCPPath(ref, peer)
		peer.receiveIKE(ref, buffer)
		return
	}
	packet := bytes.Clone(buffer.Bytes())
	buffer.Release()
	request, err := parseResponderInitRequest(packet)
	if err != nil {
		s.logger.DebugContext(s.ctx, "discard IKE_SA_INIT", describePeer(" from ", source), ": ", err)
		return
	}
	if halfOpen >= cookieHalfOpenThreshold || sourceHalfOpen >= cookieSourceHalfOpenThreshold {
		nonce := request.payloads.nonce.nonce
		cookie := request.payloads.cookie
		if cookie == nil || !s.cookies.verify(cookie.data, nonce, source.Addr(), header.initiatorSPI) {
			err = respondInitNotification(request, &notifyPayload{
				notificationType: notificationTypeCookie,
				data:             s.cookies.generate(nonce, source.Addr(), header.initiatorSPI),
			}, path)
			if err != nil {
				s.logger.DebugContext(s.ctx, "write IKE_SA_INIT cookie", describePeer(" to ", source), ": ", err)
			}
			return
		}
	}
	s.peerAccess.Lock()
	if s.ctx.Err() != nil || s.halfOpen[key] != nil {
		s.peerAccess.Unlock()
		return
	}
	peer = &serverPeer{
		server: s,
		key:    key,
		wake:   make(chan struct{}, 1),
	}
	bindServerTCPPath(ref, peer)
	s.halfOpen[key] = peer
	s.halfOpenSources[key.peer.Addr()]++
	s.peerWait.Add(1)
	s.peerAccess.Unlock()
	go peer.run(request, path)
}

func (s *Server) removeHalfOpen(peer *serverPeer) {
	s.peerAccess.Lock()
	defer s.peerAccess.Unlock()
	if s.halfOpen[peer.key] != peer {
		return
	}
	delete(s.halfOpen, peer.key)
	source := peer.key.peer.Addr()
	if s.halfOpenSources[source] <= 1 {
		delete(s.halfOpenSources, source)
	} else {
		s.halfOpenSources[source]--
	}
}

func (s *Server) allocateIKESPI(peer *serverPeer) uint64 {
	s.dispatchAccess.Lock()
	defer s.dispatchAccess.Unlock()
	for {
		spi := generateIKESPI()
		if _, used := s.ikeSPIs[spi]; !used {
			s.ikeSPIs[spi] = peer
			return spi
		}
	}
}

func (s *Server) releaseIKESPI(spi uint64) {
	s.dispatchAccess.Lock()
	defer s.dispatchAccess.Unlock()
	delete(s.ikeSPIs, spi)
}

func (s *Server) allocateChildSPI(peer *serverPeer) uint32 {
	s.dispatchAccess.Lock()
	defer s.dispatchAccess.Unlock()
	for {
		spi := generateChildSPI()
		if _, used := s.childSPIs[spi]; !used {
			s.childSPIs[spi] = peer
			return spi
		}
	}
}

func (s *Server) releaseChildSPI(spi uint32) {
	s.dispatchAccess.Lock()
	defer s.dispatchAccess.Unlock()
	delete(s.childSPIs, spi)
}
