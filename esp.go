package ikev2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"hash"
	"math"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	espHeaderLength         = 8
	espMinimumIVLength      = 8
	espMinimumHeaderLength  = espHeaderLength + espMinimumIVLength
	espMaximumIVLength      = aes.BlockSize
	espMaximumPadding       = aes.BlockSize - 1
	espMaximumICVLength     = 32
	espRekeySequence        = math.MaxUint32 - 1<<20
	espInboundRekeySequence = math.MaxUint32 - 1<<19
)

const (
	espReplayWindowSize = 256
	espReplayRingBlocks = espReplayWindowSize/64 + 1
)

var pathMTUPlateaus = []int{1492, 1472, 1450, 1400, 1360, ikeMinimumPathMTU}

type espDirection struct {
	aead  cipher.AEAD
	salt  [4]byte
	block cipher.Block
	mac   hash.Hash
}

type espSA struct {
	inboundSPI       uint32
	outboundSPI      uint32
	aead             bool
	ivLength         int
	icvLength        int
	alignment        int
	outbound         espDirection
	inbound          espDirection
	outboundSequence atomic.Uint32
	inboundAccess    sync.Mutex
	inboundHighest   atomic.Uint32
	replayBitmap     [espReplayRingBlocks]uint64
	rekeyNeeded      func()
}

func newESPSA(keys *childKeyMaterial, localIsExchangeInitiator bool, inboundSPI uint32, outboundSPI uint32, rekeyNeeded func()) (*espSA, error) {
	inboundEncryptionKey, outboundEncryptionKey := keys.initiatorEncryptionKey, keys.responderEncryptionKey
	inboundIntegrityKey, outboundIntegrityKey := keys.initiatorIntegrityKey, keys.responderIntegrityKey
	if localIsExchangeInitiator {
		inboundEncryptionKey, outboundEncryptionKey = outboundEncryptionKey, inboundEncryptionKey
		inboundIntegrityKey, outboundIntegrityKey = outboundIntegrityKey, inboundIntegrityKey
	}
	association := &espSA{
		inboundSPI:  inboundSPI,
		outboundSPI: outboundSPI,
		aead:        cryptoEncryptionIsAEAD(keys.suite.encryption),
		rekeyNeeded: rekeyNeeded,
	}
	var err error
	if association.aead {
		association.ivLength = 8
		association.icvLength = 16
		association.alignment = 4
		association.inbound, err = newESPAEADDirection(keys.suite, inboundEncryptionKey)
		if err != nil {
			return nil, err
		}
		association.outbound, err = newESPAEADDirection(keys.suite, outboundEncryptionKey)
		if err != nil {
			return nil, err
		}
		return association, nil
	}
	_, association.icvLength = cryptoIntegrityParameters(keys.suite.integrity)
	association.ivLength = aes.BlockSize
	association.alignment = aes.BlockSize
	association.inbound.block, err = aes.NewCipher(inboundEncryptionKey)
	if err != nil {
		return nil, E.Cause(err, "create inbound ESP AES cipher")
	}
	association.outbound.block, err = aes.NewCipher(outboundEncryptionKey)
	if err != nil {
		return nil, E.Cause(err, "create outbound ESP AES cipher")
	}
	association.inbound.mac = hmac.New(cryptoIntegrityHash(keys.suite.integrity), inboundIntegrityKey)
	association.outbound.mac = hmac.New(cryptoIntegrityHash(keys.suite.integrity), outboundIntegrityKey)
	return association, nil
}

func newESPAEADDirection(suite childCryptoSuite, keyMaterial []byte) (espDirection, error) {
	var direction espDirection
	keyLength := len(keyMaterial) - 4
	copy(direction.salt[:], keyMaterial[keyLength:])
	aead, err := newAEADCipher(suite.encryption, keyMaterial[:keyLength])
	if err != nil {
		return direction, E.Cause(err, "create ESP AEAD cipher")
	}
	direction.aead = aead
	return direction, nil
}

func (a *espSA) needsRekey() bool {
	return a.outboundSequence.Load() >= espRekeySequence || a.inboundHighest.Load() >= espInboundRekeySequence
}

func (a *espSA) nextSequence() (uint32, bool) {
	current := a.outboundSequence.Load()
	if current == math.MaxUint32 {
		return 0, false
	}
	sequence := current + 1
	a.outboundSequence.Store(sequence)
	if sequence == espRekeySequence {
		a.rekeyNeeded()
	}
	return sequence, true
}

func (a *espSA) seal(buffer *buf.Buffer) (*buf.Buffer, error) {
	innerLength := buffer.Len()
	nextHeader := header.IPEncapsulationProtocol(buffer.Bytes())
	sequence, loaded := a.nextSequence()
	if !loaded {
		buffer.Release()
		return nil, E.New("ESP outbound sequence exhausted")
	}
	paddingLength := (a.alignment - (innerLength+2)%a.alignment) % a.alignment
	frontLength := espHeaderLength + a.ivLength
	trailer := buffer.Extend(paddingLength + 2)
	for i := range paddingLength {
		trailer[i] = byte(i + 1)
	}
	trailer[paddingLength] = byte(paddingLength)
	trailer[paddingLength+1] = nextHeader
	header := buffer.ExtendHeader(frontLength)
	binary.BigEndian.PutUint32(header[0:4], a.outboundSPI)
	binary.BigEndian.PutUint32(header[4:8], sequence)
	plaintext := buffer.From(frontLength)
	if a.aead {
		binary.BigEndian.PutUint64(header[espHeaderLength:], uint64(sequence))
		var nonce [12]byte
		copy(nonce[:4], a.outbound.salt[:])
		copy(nonce[4:], header[espHeaderLength:])
		a.outbound.aead.Seal(plaintext[:0], nonce[:], plaintext, header[:espHeaderLength])
		buffer.Extend(a.icvLength)
		return buffer, nil
	}
	rand.Read(header[espHeaderLength:])
	cipher.NewCBCEncrypter(a.outbound.block, header[espHeaderLength:]).CryptBlocks(plaintext, plaintext)
	a.outbound.mac.Reset()
	a.outbound.mac.Write(buffer.Bytes())
	var digest [64]byte
	sum := a.outbound.mac.Sum(digest[:0])
	copy(buffer.Extend(a.icvLength), sum)
	return buffer, nil
}

func (a *espSA) open(buffer *buf.Buffer) (bool, error) {
	packet := buffer.Bytes()
	frontLength := espHeaderLength + a.ivLength
	if len(packet) < frontLength+a.alignment+a.icvLength {
		return false, E.New("truncated ESP packet")
	}
	sequence := binary.BigEndian.Uint32(packet[4:8])
	if sequence == 0 {
		return false, E.New("invalid ESP sequence: 0")
	}
	a.inboundAccess.Lock()
	defer a.inboundAccess.Unlock()
	highest := a.inboundHighest.Load()
	if sequence <= highest {
		if highest-sequence >= espReplayWindowSize {
			return false, E.New("ESP sequence is outside the replay window: ", sequence)
		}
		if a.replayBitmap[sequence/64%espReplayRingBlocks]&(1<<(sequence%64)) != 0 {
			return false, E.New("duplicate ESP sequence: ", sequence)
		}
	}
	var plaintext []byte
	if a.aead {
		var nonce [12]byte
		copy(nonce[:4], a.inbound.salt[:])
		copy(nonce[4:], packet[espHeaderLength:frontLength])
		ciphertext := packet[frontLength:]
		opened, err := a.inbound.aead.Open(ciphertext[:0], nonce[:], ciphertext, packet[:espHeaderLength])
		if err != nil {
			return false, E.Cause(err, "authenticate ESP packet with sequence ", sequence)
		}
		plaintext = opened
	} else {
		authenticatedLength := len(packet) - a.icvLength
		a.inbound.mac.Reset()
		a.inbound.mac.Write(packet[:authenticatedLength])
		var digest [64]byte
		if !hmac.Equal(a.inbound.mac.Sum(digest[:0])[:a.icvLength], packet[authenticatedLength:]) {
			return false, E.New("invalid ESP integrity check with sequence ", sequence)
		}
		plaintext = packet[frontLength:authenticatedLength]
		if len(plaintext)%aes.BlockSize != 0 {
			return false, E.New("invalid ESP AES-CBC ciphertext length: ", len(plaintext))
		}
		cipher.NewCBCDecrypter(a.inbound.block, packet[espHeaderLength:frontLength]).CryptBlocks(plaintext, plaintext)
	}
	if len(plaintext) < 2 {
		return false, E.New("truncated ESP plaintext")
	}
	paddingLength := int(plaintext[len(plaintext)-2])
	innerLength := len(plaintext) - paddingLength - 2
	if innerLength <= 0 {
		return false, E.New("invalid ESP padding length: ", paddingLength)
	}
	for i := range paddingLength {
		if plaintext[innerLength+i] != byte(i+1) {
			return false, E.New("invalid ESP padding")
		}
	}
	innerPacket := plaintext[:innerLength]
	trimmedLength := header.IPPacketLength(innerPacket)
	if trimmedLength == 0 {
		return false, E.New("invalid inner IP packet")
	}
	if plaintext[len(plaintext)-1] != header.IPEncapsulationProtocol(innerPacket) {
		return false, E.New("invalid ESP next header: ", plaintext[len(plaintext)-1])
	}
	advancedHighest := sequence > highest
	if advancedHighest {
		highestBlock := highest / 64
		clearBlocks := min(sequence/64-highestBlock, espReplayRingBlocks)
		for index := uint32(1); index <= clearBlocks; index++ {
			a.replayBitmap[(highestBlock+index)%espReplayRingBlocks] = 0
		}
		a.inboundHighest.Store(sequence)
		if highest < espInboundRekeySequence && sequence >= espInboundRekeySequence {
			a.rekeyNeeded()
		}
	}
	a.replayBitmap[sequence/64%espReplayRingBlocks] |= 1 << (sequence % 64)
	buffer.Advance(frontLength)
	buffer.Truncate(trimmedLength)
	return advancedHighest, nil
}

func espInnerMTU(pathMTU int, overhead int, ivLength int, icvLength int, alignment int) int {
	payload := pathMTU - overhead - espHeaderLength - ivLength - icvLength
	return payload&^(alignment-1) - 2
}

func (a *espSA) outerMTU(innerMTU int, overhead int) int {
	return overhead + espHeaderLength + a.ivLength + a.icvLength + (innerMTU+2+a.alignment-1)&^(a.alignment-1)
}

func lowerPathMTUPlateau(outerSize int) int {
	if plateau := common.Find(pathMTUPlateaus, func(plateau int) bool {
		return plateau < outerSize
	}); plateau != 0 {
		return plateau
	}
	return ikeMinimumPathMTU
}
