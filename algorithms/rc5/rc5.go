package rc5

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/ariollex/crypto/internal/cipher"
)

const (
	DefaultWordBits = 32
	DefaultRounds   = 12
	maxRounds       = 255
	maxKeyBytes     = 255
)

var (
	ErrInvalidWordSize = errors.New("invalid RC5 word size")
	ErrInvalidRounds   = errors.New("invalid RC5 round count")
	ErrInvalidKeySize  = errors.New("invalid RC5 key size")
	ErrKeyNotSet       = errors.New("RC5 key is not set")
)

type RC5 struct {
	wordBits int
	rounds   int
	wordMask uint64
	p, q     uint64
	subkeys  atomic.Pointer[[]uint64]
}

var _ cipher.SymmetricAlgorithm = (*RC5)(nil)

func NewRC5(wordBits, rounds int) (*RC5, error) {
	var p, q uint64
	switch wordBits {
	case 16:
		p, q = 0xb7e1, 0x9e37
	case 32:
		p, q = 0xb7e15163, 0x9e3779b9
	case 64:
		p, q = 0xb7e151628aed2a6b, 0x9e3779b97f4a7c15
	default:
		return nil, fmt.Errorf("%w: got %d bits, want 16, 32 or 64", ErrInvalidWordSize, wordBits)
	}
	if rounds < 0 || rounds > maxRounds {
		return nil, fmt.Errorf("%w: got %d, want 0 through %d", ErrInvalidRounds, rounds, maxRounds)
	}
	return &RC5{wordBits: wordBits, rounds: rounds, wordMask: ^uint64(0) >> (64 - wordBits), p: p, q: q}, nil
}

func (c *RC5) BlockSize() int {
	return 2 * (c.wordBits / 8)
}

func (c *RC5) SetRoundKeys(key cipher.RoundKey) error {
	if c.wordBits == 0 {
		return ErrInvalidWordSize
	}
	if len(key) > maxKeyBytes {
		return fmt.Errorf("%w: got %d bytes, want at most %d", ErrInvalidKeySize, len(key), maxKeyBytes)
	}

	wordBytes := c.wordBits / 8
	keyWords := make([]uint64, max(1, (len(key)+wordBytes-1)/wordBytes))
	for i, value := range key {
		keyWords[i/wordBytes] |= uint64(value) << (8 * (i % wordBytes))
	}

	subkeys := make([]uint64, 2*(c.rounds+1))
	subkeys[0] = c.p
	for i := 1; i < len(subkeys); i++ {
		subkeys[i] = (subkeys[i-1] + c.q) & c.wordMask
	}

	var a, b uint64
	i, j := 0, 0
	for range 3 * max(len(subkeys), len(keyWords)) {
		a = c.rotateLeft(subkeys[i]+a+b, 3)
		subkeys[i] = a
		b = c.rotateLeft(keyWords[j]+a+b, a+b)
		keyWords[j] = b
		i = (i + 1) % len(subkeys)
		j = (j + 1) % len(keyWords)
	}
	c.subkeys.Store(&subkeys)
	return nil
}

func (c *RC5) EncryptBlock(block []byte) ([]byte, error) {
	return c.cryptBlock(block, false)
}

func (c *RC5) DecryptBlock(block []byte) ([]byte, error) {
	return c.cryptBlock(block, true)
}

func (c *RC5) cryptBlock(block []byte, decrypt bool) ([]byte, error) {
	keys := c.subkeys.Load()
	if keys == nil {
		return nil, ErrKeyNotSet
	}
	if len(block) != c.BlockSize() {
		return nil, fmt.Errorf("%w: got %d bytes, want %d", cipher.ErrInvalidBlockSize, len(block), c.BlockSize())
	}

	subkeys := *keys
	wordBytes := c.wordBits / 8
	a, b := readWord(block[:wordBytes]), readWord(block[wordBytes:])
	if decrypt {
		for round := c.rounds; round > 0; round-- {
			b = c.rotateLeft(b-subkeys[2*round+1], -a) ^ a
			a = c.rotateLeft(a-subkeys[2*round], -b) ^ b
		}
		a = (a - subkeys[0]) & c.wordMask
		b = (b - subkeys[1]) & c.wordMask
	} else {
		a = (a + subkeys[0]) & c.wordMask
		b = (b + subkeys[1]) & c.wordMask
		for round := 1; round <= c.rounds; round++ {
			a = (c.rotateLeft(a^b, b) + subkeys[2*round]) & c.wordMask
			b = (c.rotateLeft(b^a, a) + subkeys[2*round+1]) & c.wordMask
		}
	}

	result := make([]byte, len(block))
	for i := range wordBytes {
		result[i] = byte(a >> (8 * i))
		result[wordBytes+i] = byte(b >> (8 * i))
	}
	return result, nil
}

func (c *RC5) rotateLeft(word, distance uint64) uint64 {
	shiftMask := uint64(c.wordBits - 1)
	word &= c.wordMask
	return (word<<(distance&shiftMask) | word>>(-distance&shiftMask)) & c.wordMask
}

func readWord(data []byte) uint64 {
	var word [8]byte
	copy(word[:], data)
	return binary.LittleEndian.Uint64(word[:])
}
