package ikev2

import (
	"crypto/ecdh"
	"crypto/rand"
	"math/big"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"filippo.io/bigmod"
)

const (
	modp2048PrimeHex      = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
	modp2048PrivateLength = 48
)

var (
	modp2048Prime, _ = new(big.Int).SetString(modp2048PrimeHex, 16)
	modp2048Modulus  = common.Must1(bigmod.NewModulus(modp2048Prime.Bytes()))
)

type ikeDHKeyExchange struct {
	group            transformID
	modpPrivate      []byte
	ecdhPrivate      *ecdh.PrivateKey
	encodedPublicKey []byte
}

func newIKEDHKeyExchange(group transformID) (*ikeDHKeyExchange, error) {
	switch group {
	case transformIDDiffieHellmanMODP2048:
		generator := common.Must1(bigmod.NewNat().SetBytes([]byte{2}, modp2048Modulus))
		privateValue := make([]byte, modp2048PrivateLength)
		rand.Read(privateValue)
		privateValue[0] |= 0x80
		return &ikeDHKeyExchange{
			group:            group,
			modpPrivate:      privateValue,
			encodedPublicKey: bigmod.NewNat().Exp(generator, privateValue, modp2048Modulus).Bytes(modp2048Modulus),
		}, nil
	case transformIDDiffieHellmanECP256, transformIDDiffieHellmanECP384, transformIDDiffieHellmanCurve25519:
		curve := cryptoECDHCurve(group)
		privateKey, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, E.Cause(err, "generate DH private key for group ", uint16(group))
		}
		encodedPublicKey := privateKey.PublicKey().Bytes()
		if group != transformIDDiffieHellmanCurve25519 {
			encodedPublicKey = encodedPublicKey[1:]
		}
		return &ikeDHKeyExchange{
			group:            group,
			ecdhPrivate:      privateKey,
			encodedPublicKey: encodedPublicKey,
		}, nil
	default:
		return nil, E.New("unsupported DH group: ", uint16(group))
	}
}

func (k *ikeDHKeyExchange) sharedSecret(peerPublicKey []byte) ([]byte, error) {
	if k.group == transformIDDiffieHellmanMODP2048 {
		return k.modpSharedSecret(peerPublicKey)
	}
	return k.ecdhSharedSecret(peerPublicKey)
}

func (k *ikeDHKeyExchange) modpSharedSecret(peerPublicKey []byte) ([]byte, error) {
	if len(peerPublicKey) != 256 {
		return nil, E.New("invalid MODP-2048 public key length: ", len(peerPublicKey))
	}
	peerValue := new(big.Int).SetBytes(peerPublicKey)
	upperBound := new(big.Int).Sub(modp2048Prime, big.NewInt(2))
	if peerValue.Cmp(big.NewInt(2)) < 0 || peerValue.Cmp(upperBound) > 0 {
		return nil, E.New("MODP-2048 public key is outside the valid range")
	}
	peerNatural, err := bigmod.NewNat().SetBytes(peerPublicKey, modp2048Modulus)
	if err != nil {
		return nil, E.Cause(err, "set MODP-2048 peer public value")
	}
	return bigmod.NewNat().Exp(peerNatural, k.modpPrivate, modp2048Modulus).Bytes(modp2048Modulus), nil
}

func (k *ikeDHKeyExchange) ecdhSharedSecret(peerPublicKey []byte) ([]byte, error) {
	encodedPeerPublicKey := peerPublicKey
	if k.group != transformIDDiffieHellmanCurve25519 {
		encodedPeerPublicKey = make([]byte, 1+len(peerPublicKey))
		encodedPeerPublicKey[0] = 4
		copy(encodedPeerPublicKey[1:], peerPublicKey)
	}
	peerKey, err := cryptoECDHCurve(k.group).NewPublicKey(encodedPeerPublicKey)
	if err != nil {
		return nil, E.Cause(err, "validate DH public key for group ", uint16(k.group))
	}
	sharedSecret, err := k.ecdhPrivate.ECDH(peerKey)
	if err != nil {
		return nil, E.Cause(err, "compute DH shared secret for group ", uint16(k.group))
	}
	return sharedSecret, nil
}

func cryptoECDHCurve(group transformID) ecdh.Curve {
	switch group {
	case transformIDDiffieHellmanECP256:
		return ecdh.P256()
	case transformIDDiffieHellmanECP384:
		return ecdh.P384()
	default:
		return ecdh.X25519()
	}
}
