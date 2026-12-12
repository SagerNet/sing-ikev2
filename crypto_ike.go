package ikev2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"hash"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/chacha20poly1305"
)

type ikeSKDirection struct {
	aead          cipher.AEAD
	salt          [4]byte
	block         cipher.Block
	integrityHash func() hash.Hash
	integrityKey  []byte
}

type ikeSKCipher struct {
	aead       bool
	ivLength   int
	icvLength  int
	alignment  int
	inbound    ikeSKDirection
	outbound   ikeSKDirection
	outboundIV uint64
}

func newIKESKCipher(keys *ikeKeyMaterial, localIsInitiator bool) (*ikeSKCipher, error) {
	inboundEncryptionKey, inboundIntegrityKey := keys.skEI, keys.skAI
	outboundEncryptionKey, outboundIntegrityKey := keys.skER, keys.skAR
	if localIsInitiator {
		inboundEncryptionKey, outboundEncryptionKey = outboundEncryptionKey, inboundEncryptionKey
		inboundIntegrityKey, outboundIntegrityKey = outboundIntegrityKey, inboundIntegrityKey
	}
	skCipher := &ikeSKCipher{aead: cryptoEncryptionIsAEAD(keys.suite.encryption)}
	var err error
	if skCipher.aead {
		skCipher.ivLength = 8
		skCipher.icvLength = 16
		skCipher.alignment = 1
	} else {
		skCipher.ivLength = aes.BlockSize
		_, skCipher.icvLength = cryptoIntegrityParameters(keys.suite.integrity)
		skCipher.alignment = aes.BlockSize
	}
	skCipher.inbound, err = newIKESKDirection(keys.suite, inboundEncryptionKey, inboundIntegrityKey)
	if err != nil {
		return nil, E.Cause(err, "create inbound IKE SK cipher")
	}
	skCipher.outbound, err = newIKESKDirection(keys.suite, outboundEncryptionKey, outboundIntegrityKey)
	if err != nil {
		return nil, E.Cause(err, "create outbound IKE SK cipher")
	}
	return skCipher, nil
}

func newIKESKDirection(suite ikeCryptoSuite, encryptionKey []byte, integrityKey []byte) (ikeSKDirection, error) {
	var direction ikeSKDirection
	if cryptoEncryptionIsAEAD(suite.encryption) {
		copy(direction.salt[:], encryptionKey[suite.encryptionKeyLen:])
		aead, err := newAEADCipher(suite.encryption, encryptionKey[:suite.encryptionKeyLen])
		if err != nil {
			return direction, err
		}
		direction.aead = aead
		return direction, nil
	}
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return direction, E.Cause(err, "create IKE AES cipher")
	}
	direction.block = block
	direction.integrityHash = cryptoIntegrityHash(suite.integrity)
	direction.integrityKey = integrityKey
	return direction, nil
}

func newAEADCipher(encryption transformID, key []byte) (cipher.AEAD, error) {
	if encryption == transformIDEncryptionChaCha20Poly1305 {
		return chacha20poly1305.New(key)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, E.Cause(err, "create AES cipher")
	}
	return cipher.NewGCM(block)
}

func (c *ikeSKCipher) paddedLength(payloadLength int) int {
	return payloadLength + 1 + (c.alignment-(payloadLength+1)%c.alignment)%c.alignment
}

func (c *ikeSKCipher) envelopeLength(prefixLength int, payloadLength int) int {
	return prefixLength + c.ivLength + c.paddedLength(payloadLength) + c.icvLength
}

func (c *ikeSKCipher) seal(packet []byte, prefixLength int, payloadData []byte) {
	plaintextStart := prefixLength + c.ivLength
	plaintextLength := c.paddedLength(len(payloadData))
	plaintext := packet[plaintextStart : plaintextStart+plaintextLength]
	copy(plaintext, payloadData)
	clear(plaintext[len(payloadData):])
	plaintext[plaintextLength-1] = byte(plaintextLength - len(payloadData) - 1)
	iv := packet[prefixLength:plaintextStart]
	if c.aead {
		c.outboundIV++
		binary.BigEndian.PutUint64(iv, c.outboundIV)
		var nonce [12]byte
		copy(nonce[:4], c.outbound.salt[:])
		copy(nonce[4:], iv)
		c.outbound.aead.Seal(plaintext[:0], nonce[:], plaintext, packet[:prefixLength])
		return
	}
	rand.Read(iv)
	cipher.NewCBCEncrypter(c.outbound.block, iv).CryptBlocks(plaintext, plaintext)
	authenticatedLength := len(packet) - c.icvLength
	authenticator := hmac.New(c.outbound.integrityHash, c.outbound.integrityKey)
	authenticator.Write(packet[:authenticatedLength])
	copy(packet[authenticatedLength:], authenticator.Sum(nil))
}

func (c *ikeSKCipher) open(packet []byte, prefixLength int) ([]byte, error) {
	plaintextStart := prefixLength + c.ivLength
	if len(packet) < plaintextStart+c.alignment+c.icvLength {
		return nil, E.New("truncated IKE encrypted payload")
	}
	iv := packet[prefixLength:plaintextStart]
	var plaintext []byte
	if c.aead {
		var nonce [12]byte
		copy(nonce[:4], c.inbound.salt[:])
		copy(nonce[4:], iv)
		ciphertext := packet[plaintextStart:]
		opened, err := c.inbound.aead.Open(nil, nonce[:], ciphertext, packet[:prefixLength])
		if err != nil {
			return nil, E.Cause(err, "authenticate IKE encrypted payload")
		}
		plaintext = opened
	} else {
		authenticatedLength := len(packet) - c.icvLength
		authenticator := hmac.New(c.inbound.integrityHash, c.inbound.integrityKey)
		authenticator.Write(packet[:authenticatedLength])
		if !hmac.Equal(authenticator.Sum(nil)[:c.icvLength], packet[authenticatedLength:]) {
			return nil, E.New("invalid IKE integrity check")
		}
		ciphertext := packet[plaintextStart:authenticatedLength]
		if len(ciphertext)%aes.BlockSize != 0 {
			return nil, E.New("invalid IKE AES-CBC ciphertext length: ", len(ciphertext))
		}
		plaintext = make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(c.inbound.block, iv).CryptBlocks(plaintext, ciphertext)
	}
	paddingLength := int(plaintext[len(plaintext)-1])
	if paddingLength > len(plaintext)-1 {
		return nil, E.New("invalid IKE padding length: ", paddingLength)
	}
	return plaintext[:len(plaintext)-paddingLength-1], nil
}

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
