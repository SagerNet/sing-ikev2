package ikev2

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"

	"github.com/sagernet/sing/common"
)

type ikeKeyMaterial struct {
	suite ikeCryptoSuite
	skD   []byte
	skAI  []byte
	skAR  []byte
	skEI  []byte
	skER  []byte
	skPI  []byte
	skPR  []byte
}

type childKeyMaterial struct {
	suite                  childCryptoSuite
	initiatorEncryptionKey []byte
	initiatorIntegrityKey  []byte
	responderEncryptionKey []byte
	responderIntegrityKey  []byte
}

func cryptoPRF(pseudorandom transformID, key []byte, data []byte) []byte {
	hashFunction, _ := cryptoPRFParameters(pseudorandom)
	authenticator := hmac.New(hashFunction, key)
	authenticator.Write(data)
	return authenticator.Sum(nil)
}

func expandIKEKeyMaterial(suite ikeCryptoSuite, skeyseed []byte, initiatorNonce []byte, responderNonce []byte, initiatorSPI uint64, responderSPI uint64) *ikeKeyMaterial {
	hashFunction, prfKeyLength := cryptoPRFParameters(suite.pseudorandom)
	integrityKeyLength, _ := cryptoIntegrityParameters(suite.integrity)
	encryptionKeyLength := suite.encryptionKeyLen + cryptoEncryptionSaltLength(suite.encryption)
	seed := make([]byte, 0, len(initiatorNonce)+len(responderNonce)+16)
	seed = append(seed, initiatorNonce...)
	seed = append(seed, responderNonce...)
	seed = binary.BigEndian.AppendUint64(seed, initiatorSPI)
	seed = binary.BigEndian.AppendUint64(seed, responderSPI)
	expanded := common.Must1(hkdf.Expand(hashFunction, skeyseed, string(seed), 3*prfKeyLength+2*integrityKeyLength+2*encryptionKeyLength))
	take := func(length int) []byte {
		value := expanded[:length:length]
		expanded = expanded[length:]
		return value
	}
	return &ikeKeyMaterial{
		suite: suite,
		skD:   take(prfKeyLength),
		skAI:  take(integrityKeyLength),
		skAR:  take(integrityKeyLength),
		skEI:  take(encryptionKeyLength),
		skER:  take(encryptionKeyLength),
		skPI:  take(prfKeyLength),
		skPR:  take(prfKeyLength),
	}
}

func deriveIKEKeyMaterial(suite ikeCryptoSuite, initiatorNonce []byte, responderNonce []byte, sharedSecret []byte, initiatorSPI uint64, responderSPI uint64) *ikeKeyMaterial {
	nonceSeed := make([]byte, 0, len(initiatorNonce)+len(responderNonce))
	nonceSeed = append(nonceSeed, initiatorNonce...)
	nonceSeed = append(nonceSeed, responderNonce...)
	skeyseed := cryptoPRF(suite.pseudorandom, nonceSeed, sharedSecret)
	return expandIKEKeyMaterial(suite, skeyseed, initiatorNonce, responderNonce, initiatorSPI, responderSPI)
}

func deriveChildKeyMaterial(ikeKeys *ikeKeyMaterial, suite childCryptoSuite, seed []byte) *childKeyMaterial {
	integrityKeyLength, _ := cryptoIntegrityParameters(suite.integrity)
	encryptionKeyLength := suite.encryptionKeyLen + cryptoEncryptionSaltLength(suite.encryption)
	hashFunction, _ := cryptoPRFParameters(ikeKeys.suite.pseudorandom)
	expanded := common.Must1(hkdf.Expand(hashFunction, ikeKeys.skD, string(seed), 2*(encryptionKeyLength+integrityKeyLength)))
	take := func(length int) []byte {
		value := expanded[:length:length]
		expanded = expanded[length:]
		return value
	}
	return &childKeyMaterial{
		suite:                  suite,
		initiatorEncryptionKey: take(encryptionKeyLength),
		initiatorIntegrityKey:  take(integrityKeyLength),
		responderEncryptionKey: take(encryptionKeyLength),
		responderIntegrityKey:  take(integrityKeyLength),
	}
}

func cryptoPRFParameters(pseudorandom transformID) (func() hash.Hash, int) {
	switch pseudorandom {
	case transformIDPseudorandomHMACSHA1:
		return sha1.New, sha1.Size
	case transformIDPseudorandomHMACSHA384:
		return sha512.New384, sha512.Size384
	case transformIDPseudorandomHMACSHA512:
		return sha512.New, sha512.Size
	default:
		return sha256.New, sha256.Size
	}
}

func cryptoIntegrityParameters(integrity transformID) (int, int) {
	switch integrity {
	case transformIDIntegrityHMACSHA196:
		return sha1.Size, 12
	case transformIDIntegrityHMACSHA256128:
		return sha256.Size, 16
	case transformIDIntegrityHMACSHA384192:
		return sha512.Size384, 24
	case transformIDIntegrityHMACSHA512256:
		return sha512.Size, 32
	default:
		return 0, 0
	}
}

func cryptoIntegrityHash(integrity transformID) func() hash.Hash {
	switch integrity {
	case transformIDIntegrityHMACSHA196:
		return sha1.New
	case transformIDIntegrityHMACSHA384192:
		return sha512.New384
	case transformIDIntegrityHMACSHA512256:
		return sha512.New
	default:
		return sha256.New
	}
}
