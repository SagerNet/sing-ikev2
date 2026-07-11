package ikev2

import (
	"crypto/mlkem"

	E "github.com/sagernet/sing/common/exceptions"
)

type ikeKeyEncapsulation struct {
	method            transformID
	decapsulation768  *mlkem.DecapsulationKey768
	decapsulation1024 *mlkem.DecapsulationKey1024
	keyExchangeData   []byte
	sharedSecret      []byte
}

func newIKEKeyEncapsulationInitiator(method transformID) (*ikeKeyEncapsulation, error) {
	switch method {
	case transformIDKeyExchangeMLKEM768:
		decapsulation, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, E.Cause(err, "generate ML-KEM-768 decapsulation key")
		}
		return &ikeKeyEncapsulation{
			method:           method,
			decapsulation768: decapsulation,
			keyExchangeData:  decapsulation.EncapsulationKey().Bytes(),
		}, nil
	case transformIDKeyExchangeMLKEM1024:
		decapsulation, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, E.Cause(err, "generate ML-KEM-1024 decapsulation key")
		}
		return &ikeKeyEncapsulation{
			method:            method,
			decapsulation1024: decapsulation,
			keyExchangeData:   decapsulation.EncapsulationKey().Bytes(),
		}, nil
	default:
		return nil, E.New("unsupported additional key exchange method: ", uint16(method))
	}
}

func newIKEKeyEncapsulationResponder(method transformID, initiatorData []byte) (*ikeKeyEncapsulation, error) {
	switch method {
	case transformIDKeyExchangeMLKEM768:
		encapsulation, err := mlkem.NewEncapsulationKey768(initiatorData)
		if err != nil {
			return nil, E.Cause(err, "load ML-KEM-768 encapsulation key")
		}
		sharedSecret, ciphertext := encapsulation.Encapsulate()
		return &ikeKeyEncapsulation{method: method, keyExchangeData: ciphertext, sharedSecret: sharedSecret}, nil
	case transformIDKeyExchangeMLKEM1024:
		encapsulation, err := mlkem.NewEncapsulationKey1024(initiatorData)
		if err != nil {
			return nil, E.Cause(err, "load ML-KEM-1024 encapsulation key")
		}
		sharedSecret, ciphertext := encapsulation.Encapsulate()
		return &ikeKeyEncapsulation{method: method, keyExchangeData: ciphertext, sharedSecret: sharedSecret}, nil
	default:
		return nil, E.New("unsupported additional key exchange method: ", uint16(method))
	}
}

func (k *ikeKeyEncapsulation) decapsulate(responderData []byte) ([]byte, error) {
	var sharedSecret []byte
	var err error
	if k.method == transformIDKeyExchangeMLKEM768 {
		sharedSecret, err = k.decapsulation768.Decapsulate(responderData)
	} else {
		sharedSecret, err = k.decapsulation1024.Decapsulate(responderData)
	}
	if err != nil {
		return nil, E.Cause(err, "decapsulate additional key exchange shared secret")
	}
	return sharedSecret, nil
}

func cryptoKeyEncapsulationAllowed(method transformID) bool {
	return method == transformIDKeyExchangeMLKEM768 || method == transformIDKeyExchangeMLKEM1024
}
