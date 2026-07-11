package ikev2

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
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
