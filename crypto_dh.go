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
	modp1024PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF"
	modp2048PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
	modp3072PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
	modp4096PrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF"
)

type modpGroup struct {
	prime         *big.Int
	modulus       *bigmod.Modulus
	privateLength int
}

func newMODPGroup(primeHex string, privateLength int) *modpGroup {
	prime, _ := new(big.Int).SetString(primeHex, 16)
	return &modpGroup{
		prime:         prime,
		modulus:       common.Must1(bigmod.NewModulus(prime.Bytes())),
		privateLength: privateLength,
	}
}

var modpGroups = map[transformID]*modpGroup{
	transformIDDiffieHellmanMODP1024: newMODPGroup(modp1024PrimeHex, 32),
	transformIDDiffieHellmanMODP2048: newMODPGroup(modp2048PrimeHex, 48),
	transformIDDiffieHellmanMODP3072: newMODPGroup(modp3072PrimeHex, 48),
	transformIDDiffieHellmanMODP4096: newMODPGroup(modp4096PrimeHex, 64),
}

var ecdhCurves = map[transformID]ecdh.Curve{
	transformIDDiffieHellmanECP256:     ecdh.P256(),
	transformIDDiffieHellmanECP384:     ecdh.P384(),
	transformIDDiffieHellmanECP521:     ecdh.P521(),
	transformIDDiffieHellmanCurve25519: ecdh.X25519(),
}

type ikeDHKeyExchange struct {
	group            transformID
	modp             *modpGroup
	modpPrivate      []byte
	ecdhPrivate      *ecdh.PrivateKey
	encodedPublicKey []byte
}

func newIKEDHKeyExchange(group transformID) (*ikeDHKeyExchange, error) {
	if modp := modpGroups[group]; modp != nil {
		generator := common.Must1(bigmod.NewNat().SetBytes([]byte{2}, modp.modulus))
		privateValue := make([]byte, modp.privateLength)
		rand.Read(privateValue)
		privateValue[0] |= 0x80
		return &ikeDHKeyExchange{
			group:            group,
			modp:             modp,
			modpPrivate:      privateValue,
			encodedPublicKey: bigmod.NewNat().Exp(generator, privateValue, modp.modulus).Bytes(modp.modulus),
		}, nil
	}
	curve := ecdhCurves[group]
	if curve == nil {
		return nil, E.New("unsupported DH group: ", uint16(group))
	}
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
}

func (k *ikeDHKeyExchange) publicData() []byte {
	return k.encodedPublicKey
}

func (k *ikeDHKeyExchange) sharedSecret(peerPublicKey []byte) ([]byte, error) {
	if k.modp != nil {
		return k.modpSharedSecret(peerPublicKey)
	}
	return k.ecdhSharedSecret(peerPublicKey)
}

func (k *ikeDHKeyExchange) modpSharedSecret(peerPublicKey []byte) ([]byte, error) {
	if len(peerPublicKey) != k.modp.modulus.Size() {
		return nil, E.New("invalid MODP public key length for group ", uint16(k.group), ": ", len(peerPublicKey))
	}
	peerValue := new(big.Int).SetBytes(peerPublicKey)
	upperBound := new(big.Int).Sub(k.modp.prime, big.NewInt(2))
	if peerValue.Cmp(big.NewInt(2)) < 0 || peerValue.Cmp(upperBound) > 0 {
		return nil, E.New("MODP public key is outside the valid range for group ", uint16(k.group))
	}
	peerNatural, err := bigmod.NewNat().SetBytes(peerPublicKey, k.modp.modulus)
	if err != nil {
		return nil, E.Cause(err, "set MODP peer public value")
	}
	return bigmod.NewNat().Exp(peerNatural, k.modpPrivate, k.modp.modulus).Bytes(k.modp.modulus), nil
}

func (k *ikeDHKeyExchange) ecdhSharedSecret(peerPublicKey []byte) ([]byte, error) {
	encodedPeerPublicKey := peerPublicKey
	if k.group != transformIDDiffieHellmanCurve25519 {
		encodedPeerPublicKey = make([]byte, 1+len(peerPublicKey))
		encodedPeerPublicKey[0] = 4
		copy(encodedPeerPublicKey[1:], peerPublicKey)
	}
	peerKey, err := ecdhCurves[k.group].NewPublicKey(encodedPeerPublicKey)
	if err != nil {
		return nil, E.Cause(err, "validate DH public key for group ", uint16(k.group))
	}
	sharedSecret, err := k.ecdhPrivate.ECDH(peerKey)
	if err != nil {
		return nil, E.Cause(err, "compute DH shared secret for group ", uint16(k.group))
	}
	return sharedSecret, nil
}
