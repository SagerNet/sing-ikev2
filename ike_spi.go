package ikev2

import (
	"crypto/rand"
	"encoding/binary"
)

func generateIKESPI() uint64 {
	var randomData [8]byte
	for {
		rand.Read(randomData[:])
		spi := binary.BigEndian.Uint64(randomData[:])
		if spi != 0 {
			return spi
		}
	}
}

func generateChildSPI() uint32 {
	var randomData [4]byte
	for {
		rand.Read(randomData[:])
		spi := binary.BigEndian.Uint32(randomData[:])
		if spi >= 256 {
			return spi
		}
	}
}

func generateIKENonce() []byte {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	return nonce
}
