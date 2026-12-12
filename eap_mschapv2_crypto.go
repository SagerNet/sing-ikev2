package ikev2

import (
	"crypto/des"
	"crypto/sha1"
	"encoding/binary"
	"math/bits"
	"unicode/utf16"
	"unicode/utf8"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/md4"
)

const (
	eapMSCHAPv2AuthenticatorMagic1 = "Magic server to client signing constant"
	eapMSCHAPv2AuthenticatorMagic2 = "Pad to make it do more than one iteration"
	eapMSCHAPv2MasterKeyMagic      = "This is the MPPE Master Key"
	eapMSCHAPv2ClientSendMagic     = "On the client side, this is the send key; on the server side, it is the receive key."
	eapMSCHAPv2ClientReceiveMagic  = "On the client side, this is the receive key; on the server side, it is the send key."
)

type eapMSCHAPv2KeyMaterial struct {
	ntResponse            [eapMSCHAPv2NTResponseLength]byte
	authenticatorResponse [eapMSCHAPv2AuthenticatorLength]byte
	msk                   [64]byte
}

func deriveEAPMSCHAPv2KeyMaterial(
	authenticatorChallenge [eapMSCHAPv2ChallengeLength]byte,
	peerChallenge [eapMSCHAPv2ChallengeLength]byte,
	username []byte,
	passwordHash [16]byte,
) eapMSCHAPv2KeyMaterial {
	passwordHashHash := md4Sum(passwordHash[:])
	challengeHasher := sha1.New()
	challengeHasher.Write(peerChallenge[:])
	challengeHasher.Write(authenticatorChallenge[:])
	challengeHasher.Write(username)
	var challengeHash [8]byte
	copy(challengeHash[:], challengeHasher.Sum(nil))
	ntResponse := eapMSCHAPv2ChallengeResponse(challengeHash, passwordHash)
	return eapMSCHAPv2KeyMaterial{
		ntResponse:            ntResponse,
		authenticatorResponse: eapMSCHAPv2AuthenticatorResponse(passwordHashHash, ntResponse, challengeHash),
		msk:                   eapMSCHAPv2MasterSessionKey(passwordHashHash, ntResponse),
	}
}

func eapMSCHAPv2NTPasswordHash(password string) ([16]byte, error) {
	validationError := validateEAPMSCHAPv2Password(password)
	if validationError != nil {
		return [16]byte{}, validationError
	}
	passwordCodeUnits := utf16.Encode([]rune(password))
	encodedPassword := make([]byte, len(passwordCodeUnits)*2)
	for codeUnitIndex, codeUnit := range passwordCodeUnits {
		binary.LittleEndian.PutUint16(encodedPassword[codeUnitIndex*2:], codeUnit)
	}
	return md4Sum(encodedPassword), nil
}

func validateEAPMSCHAPv2Password(password string) error {
	if !utf8.ValidString(password) {
		return E.New("EAP-MSCHAPv2 password is not valid UTF-8")
	}
	if utf8.RuneCountInString(password) > 256 {
		return E.New("EAP-MSCHAPv2 password exceeds 256 Unicode characters")
	}
	return nil
}

func md4Sum(data []byte) [16]byte {
	hasher := md4.New()
	hasher.Write(data)
	var digest [16]byte
	copy(digest[:], hasher.Sum(nil))
	return digest
}

func eapMSCHAPv2ChallengeResponse(challenge [8]byte, passwordHash [16]byte) [eapMSCHAPv2NTResponseLength]byte {
	var paddedPasswordHash [21]byte
	copy(paddedPasswordHash[:], passwordHash[:])
	var response [eapMSCHAPv2NTResponseLength]byte
	for keyIndex := range 3 {
		var compressedKey [7]byte
		copy(compressedKey[:], paddedPasswordHash[keyIndex*7:(keyIndex+1)*7])
		expandedKey := expandEAPMSCHAPv2DESKey(compressedKey)
		blockCipher, _ := des.NewCipher(expandedKey[:])
		blockCipher.Encrypt(response[keyIndex*8:(keyIndex+1)*8], challenge[:])
	}
	return response
}

func expandEAPMSCHAPv2DESKey(compressedKey [7]byte) [8]byte {
	var expandedKey [8]byte
	expandedKey[0] = compressedKey[0] & 0xfe
	expandedKey[1] = (compressedKey[0]<<7 | compressedKey[1]>>1) & 0xfe
	expandedKey[2] = (compressedKey[1]<<6 | compressedKey[2]>>2) & 0xfe
	expandedKey[3] = (compressedKey[2]<<5 | compressedKey[3]>>3) & 0xfe
	expandedKey[4] = (compressedKey[3]<<4 | compressedKey[4]>>4) & 0xfe
	expandedKey[5] = (compressedKey[4]<<3 | compressedKey[5]>>5) & 0xfe
	expandedKey[6] = (compressedKey[5]<<2 | compressedKey[6]>>6) & 0xfe
	expandedKey[7] = compressedKey[6] << 1 & 0xfe
	for keyByteIndex := range expandedKey {
		if bits.OnesCount8(expandedKey[keyByteIndex])%2 == 0 {
			expandedKey[keyByteIndex] |= 1
		}
	}
	return expandedKey
}

func eapMSCHAPv2AuthenticatorResponse(
	passwordHashHash [16]byte,
	ntResponse [eapMSCHAPv2NTResponseLength]byte,
	challengeHash [8]byte,
) [eapMSCHAPv2AuthenticatorLength]byte {
	firstHasher := sha1.New()
	firstHasher.Write(passwordHashHash[:])
	firstHasher.Write(ntResponse[:])
	firstHasher.Write([]byte(eapMSCHAPv2AuthenticatorMagic1))
	secondHasher := sha1.New()
	secondHasher.Write(firstHasher.Sum(nil))
	secondHasher.Write(challengeHash[:])
	secondHasher.Write([]byte(eapMSCHAPv2AuthenticatorMagic2))
	var authenticatorResponse [eapMSCHAPv2AuthenticatorLength]byte
	copy(authenticatorResponse[:], secondHasher.Sum(nil))
	return authenticatorResponse
}

func eapMSCHAPv2MasterSessionKey(
	passwordHashHash [16]byte,
	ntResponse [eapMSCHAPv2NTResponseLength]byte,
) [64]byte {
	masterHasher := sha1.New()
	masterHasher.Write(passwordHashHash[:])
	masterHasher.Write(ntResponse[:])
	masterHasher.Write([]byte(eapMSCHAPv2MasterKeyMagic))
	masterKey := masterHasher.Sum(nil)[:16]
	var firstPad [40]byte
	var secondPad [40]byte
	for padIndex := range secondPad {
		secondPad[padIndex] = 0xf2
	}
	var msk [64]byte
	for keyIndex, magic := range []string{eapMSCHAPv2ClientSendMagic, eapMSCHAPv2ClientReceiveMagic} {
		hasher := sha1.New()
		hasher.Write(masterKey)
		hasher.Write(firstPad[:])
		hasher.Write([]byte(magic))
		hasher.Write(secondPad[:])
		copy(msk[keyIndex*16:(keyIndex+1)*16], hasher.Sum(nil))
	}
	return msk
}
