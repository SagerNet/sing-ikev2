package ikev2

import (
	"crypto/mlkem"

	E "github.com/sagernet/sing/common/exceptions"
)

func keyEncapsulationSupported(method transformID) bool {
	return method == transformIDKeyExchangeMLKEM768 || method == transformIDKeyExchangeMLKEM1024
}

type ikeKeyEncapsulation struct {
	method            transformID
	decapsulation768  *mlkem.DecapsulationKey768
	decapsulation1024 *mlkem.DecapsulationKey1024
	encapsulationKey  []byte
}

func newIKEKeyEncapsulation(method transformID) (*ikeKeyEncapsulation, error) {
	switch method {
	case transformIDKeyExchangeMLKEM768:
		decapsulation, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, E.Cause(err, "generate ML-KEM-768 decapsulation key")
		}
		return &ikeKeyEncapsulation{
			method:           method,
			decapsulation768: decapsulation,
			encapsulationKey: decapsulation.EncapsulationKey().Bytes(),
		}, nil
	case transformIDKeyExchangeMLKEM1024:
		decapsulation, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, E.Cause(err, "generate ML-KEM-1024 decapsulation key")
		}
		return &ikeKeyEncapsulation{
			method:            method,
			decapsulation1024: decapsulation,
			encapsulationKey:  decapsulation.EncapsulationKey().Bytes(),
		}, nil
	default:
		return nil, E.New("unsupported key encapsulation method: ", uint16(method))
	}
}

func (k *ikeKeyEncapsulation) publicData() []byte {
	return k.encapsulationKey
}

func (k *ikeKeyEncapsulation) sharedSecret(ciphertext []byte) ([]byte, error) {
	var sharedSecret []byte
	var err error
	if k.method == transformIDKeyExchangeMLKEM768 {
		sharedSecret, err = k.decapsulation768.Decapsulate(ciphertext)
	} else {
		sharedSecret, err = k.decapsulation1024.Decapsulate(ciphertext)
	}
	if err != nil {
		return nil, E.Cause(err, "decapsulate ML-KEM shared secret")
	}
	return sharedSecret, nil
}

func encapsulateIKEKey(method transformID, encapsulationKey []byte) (ciphertext []byte, sharedSecret []byte, err error) {
	switch method {
	case transformIDKeyExchangeMLKEM768:
		key, err := mlkem.NewEncapsulationKey768(encapsulationKey)
		if err != nil {
			return nil, nil, E.Cause(err, "load ML-KEM-768 encapsulation key")
		}
		sharedSecret, ciphertext = key.Encapsulate()
		return ciphertext, sharedSecret, nil
	case transformIDKeyExchangeMLKEM1024:
		key, err := mlkem.NewEncapsulationKey1024(encapsulationKey)
		if err != nil {
			return nil, nil, E.Cause(err, "load ML-KEM-1024 encapsulation key")
		}
		sharedSecret, ciphertext = key.Encapsulate()
		return ciphertext, sharedSecret, nil
	default:
		return nil, nil, E.New("unsupported key encapsulation method: ", uint16(method))
	}
}
