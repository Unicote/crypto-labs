package diffiehellman

import (
	"crypto/rand"
	"errors"
	"math/big"
	"math/bits"

	"github.com/ariollex/crypto/internal/numtheory"
	"github.com/ariollex/crypto/internal/primality"
)

const DefaultBits = 256
const probability = 0.999999999999

var (
	ErrInvalidParameters = errors.New("invalid Diffie-Hellman parameters")
	ErrInvalidPublicKey  = errors.New("invalid Diffie-Hellman public key")
	ErrInvalidKeySize    = errors.New("invalid symmetric key size")
)

type Parameters struct {
	P *big.Int
	G *big.Int
}

type Participant struct {
	parameters Parameters
	private    *big.Int
	public     *big.Int
}

func GenerateParameters(bits int) (Parameters, error) {
	if bits < 17 {
		return Parameters{}, ErrInvalidParameters
	}
	one, two := big.NewInt(1), big.NewInt(2)
	for {
		q, err := primality.Generate(primality.MillerRabin, probability, bits-1)
		if err != nil {
			return Parameters{}, err
		}
		p := new(big.Int).Add(new(big.Int).Lsh(q, 1), one)
		prime, err := primality.MillerRabin.IsProbablyPrime(p, probability)
		if err != nil {
			return Parameters{}, err
		}
		if !prime {
			continue
		}
		phi := new(big.Int).Sub(p, one)
		for g := big.NewInt(2); g.Cmp(phi) < 0; g.Add(g, one) {
			if numtheory.IsPrimitiveRoot(g, p, phi, []*big.Int{two, q}) {
				return Parameters{P: p, G: g}, nil
			}
		}
	}
}

func (parameters Parameters) Validate() error {
	one, two := big.NewInt(1), big.NewInt(2)
	if parameters.P == nil || parameters.G == nil || parameters.P.Cmp(big.NewInt(7)) < 0 || parameters.P.Bit(0) == 0 {
		return ErrInvalidParameters
	}
	phi := new(big.Int).Sub(parameters.P, one)
	if parameters.G.Cmp(two) < 0 || parameters.G.Cmp(phi) >= 0 {
		return ErrInvalidParameters
	}
	q := new(big.Int).Rsh(phi, 1)
	for _, n := range []*big.Int{parameters.P, q} {
		prime, err := primality.MillerRabin.IsProbablyPrime(n, probability)
		if err != nil {
			return err
		}
		if !prime {
			return ErrInvalidParameters
		}
	}
	if !numtheory.IsPrimitiveRoot(parameters.G, parameters.P, phi, []*big.Int{two, q}) {
		return ErrInvalidParameters
	}
	return nil
}

func NewParticipant(parameters Parameters) (*Participant, error) {
	if err := parameters.Validate(); err != nil {
		return nil, err
	}
	parameters = Parameters{P: new(big.Int).Set(parameters.P), G: new(big.Int).Set(parameters.G)}
	bound := new(big.Int).Sub(parameters.P, big.NewInt(3))
	q := new(big.Int).Rsh(parameters.P, 1)
	for {
		private, err := rand.Int(rand.Reader, bound)
		if err != nil {
			return nil, err
		}
		private.Add(private, big.NewInt(2))
		if private.Cmp(q) == 0 {
			continue
		}
		public := numtheory.ModPow(new(big.Int).Set(parameters.G), private, parameters.P)
		return &Participant{parameters: parameters, private: private, public: public}, nil
	}
}

func (participant *Participant) PublicKey() *big.Int {
	return new(big.Int).Set(participant.public)
}

func (participant *Participant) SharedSecret(public *big.Int) (*big.Int, error) {
	upper := new(big.Int).Sub(participant.parameters.P, big.NewInt(1))
	if public == nil || public.Cmp(big.NewInt(2)) < 0 || public.Cmp(upper) >= 0 {
		return nil, ErrInvalidPublicKey
	}
	secret := numtheory.ModPow(new(big.Int).Set(public), participant.private, participant.parameters.P)
	return secret, nil
}

func DeriveKey(secret *big.Int, size int) ([]byte, error) {
	if size != 8 && size != 16 && size != 24 && size != 32 {
		return nil, ErrInvalidKeySize
	}
	if secret == nil || secret.Sign() <= 0 {
		return nil, ErrInvalidParameters
	}
	if size == 8 {
		modulus := new(big.Int).Lsh(big.NewInt(1), 56)
		value := new(big.Int).Mod(secret, modulus).Uint64()
		key := make([]byte, 8)
		for i := len(key) - 1; i >= 0; i-- {
			key[i] = byte(value&0x7f) << 1
			if bits.OnesCount8(key[i])%2 == 0 {
				key[i] |= 1
			}
			value >>= 7
		}
		return key, nil
	}
	modulus := new(big.Int).Lsh(big.NewInt(1), uint(size*8))
	return new(big.Int).Mod(secret, modulus).FillBytes(make([]byte, size)), nil
}
