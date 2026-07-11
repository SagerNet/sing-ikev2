package ikev2

import (
	"encoding/binary"
	"slices"
)

type ikeIntermediateAuthenticator struct {
	initiatorDigest []byte
	responderDigest []byte
	used            bool
}

func intermediateAuthenticationChunk(header ikeHeader, firstPayload payloadType, payloadData []byte) []byte {
	chunk := make([]byte, ikeEncryptedHeaderLength+len(payloadData))
	header.nextPayload = payloadTypeEncrypted
	header.length = uint32(len(chunk))
	putIKEHeader(chunk, header)
	chunk[ikeHeaderLength] = byte(firstPayload)
	binary.BigEndian.PutUint16(chunk[ikeHeaderLength+2:], uint16(4+len(payloadData)))
	copy(chunk[ikeEncryptedHeaderLength:], payloadData)
	return chunk
}

func (a *ikeIntermediateAuthenticator) accumulate(keys *ikeKeyMaterial, request *ikeProtectedMessage, response *ikeProtectedMessage) {
	requestChunk := intermediateAuthenticationChunk(request.header, request.firstPayload, request.payloadData)
	responseChunk := intermediateAuthenticationChunk(response.header, response.firstPayload, response.payloadData)
	a.initiatorDigest = cryptoPRF(keys.suite.pseudorandom, keys.skPI, slices.Concat(a.initiatorDigest, requestChunk))
	a.responderDigest = cryptoPRF(keys.suite.pseudorandom, keys.skPR, slices.Concat(a.responderDigest, responseChunk))
	a.used = true
}

func (a *ikeIntermediateAuthenticator) signedOctetsSuffix(authenticationMessageID uint32) []byte {
	if !a.used {
		return nil
	}
	return binary.BigEndian.AppendUint32(slices.Concat(a.initiatorDigest, a.responderDigest), authenticationMessageID)
}

func deriveIntermediateIKEKeyMaterial(previousKeys *ikeKeyMaterial, sharedSecret []byte, initiatorNonce []byte, responderNonce []byte, initiatorSPI uint64, responderSPI uint64) *ikeKeyMaterial {
	skeyseed := cryptoPRF(previousKeys.suite.pseudorandom, previousKeys.skD, slices.Concat(sharedSecret, initiatorNonce, responderNonce))
	return expandIKEKeyMaterial(previousKeys.suite, skeyseed, initiatorNonce, responderNonce, initiatorSPI, responderSPI)
}
