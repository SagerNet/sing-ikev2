package ikev2

import (
	"slices"
)

const ikePSKKeyPad = "Key Pad for IKEv2"

type ikeHandshake struct {
	initRequest                   []byte
	initResponse                  []byte
	initiatorNonce                []byte
	responderNonce                []byte
	peerSignatureHashes           []signatureHashAlgorithm
	peerSignatureHashNotification bool
	intermediate                  ikeIntermediateAuthenticator
	intermediateOctets            []byte
}

func (h *ikeHandshake) signedOctets(keys *ikeKeyMaterial, authenticatingInitiator bool, identificationBody []byte) []byte {
	message, nonce, skP := h.initResponse, h.initiatorNonce, keys.skPR
	if authenticatingInitiator {
		message, nonce, skP = h.initRequest, h.responderNonce, keys.skPI
	}
	macedIdentification := cryptoPRF(keys.suite.pseudorandom, skP, identificationBody)
	return slices.Concat(message, nonce, macedIdentification, h.intermediateOctets)
}

func computePSKAuthentication(pseudorandom transformID, psk []byte, signedOctets []byte) []byte {
	return cryptoPRF(pseudorandom, cryptoPRF(pseudorandom, psk, []byte(ikePSKKeyPad)), signedOctets)
}
