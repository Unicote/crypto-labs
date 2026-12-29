package serpent

import (
	"encoding/binary"
	"fmt"
	"math/bits"

	"github.com/ariollex/crypto/cipher"
	"github.com/ariollex/crypto/internal/bitops"
	"github.com/ariollex/crypto/internal/spnetwork"
)

const (
	blockSize = 16
	rounds    = 32
	phi       = 0x9e3779b9
)

type Serpent = spnetwork.Network

type parameters struct{}

func NewSerpent() (*Serpent, error) {
	config := parameters{}
	return spnetwork.NewSPNetwork(config, config, blockSize)
}

func (parameters) ExpandKey(key cipher.RoundKey) ([]cipher.RoundKey, error) {
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return nil, fmt.Errorf("%w: got %d bytes, want 16, 24 or 32", spnetwork.ErrInvalidKeySize, len(key))
	}

	var paddedKey [32]byte
	copy(paddedKey[:], key)
	if len(key) < len(paddedKey) {
		paddedKey[len(key)] = 1
	}

	const keyWords = 8
	var prekeys [keyWords + 4*(rounds+1)]uint32
	for i := range keyWords {
		prekeys[i] = binary.LittleEndian.Uint32(paddedKey[4*i:])
	}
	for i := keyWords; i < len(prekeys); i++ {
		prekeys[i] = bits.RotateLeft32(prekeys[i-8]^prekeys[i-5]^prekeys[i-3]^prekeys[i-1]^phi^uint32(i-keyWords), 11)
	}

	var schedule [rounds + 1][blockSize]byte
	roundKeys := make([]cipher.RoundKey, len(schedule))
	for round := range schedule {
		offset := keyWords + 4*round
		words := [4]uint32(prekeys[offset : offset+4])
		words = applySBox(words, &sBoxes[(3-round)&7])
		writeWords(schedule[round][:], words)
		roundKeys[round] = schedule[round][:]
	}
	return roundKeys, nil
}

func (p parameters) EncryptRound(state []byte, keys []cipher.RoundKey, round int) error {
	if err := bitops.XOR(state, keys[round]); err != nil {
		return err
	}
	words := applySBox(readWords(state), &sBoxes[round%8])
	if round < rounds-1 {
		writeWords(state, linearTransform(words))
		return nil
	}
	writeWords(state, words)
	return p.KeyMixing(state, keys[round])
}

func (p parameters) DecryptRound(state []byte, keys []cipher.RoundKey, round int) error {
	if round == rounds-1 {
		if err := p.KeyMixing(state, keys[rounds]); err != nil {
			return err
		}
	}
	words := readWords(state)
	if round < rounds-1 {
		words = inverseLinearTransform(words)
	}
	writeWords(state, applySBox(words, &inverseSBoxes[round%8]))
	return p.KeyMixing(state, keys[round])
}

func readWords(state []byte) [4]uint32 {
	return [4]uint32{
		binary.LittleEndian.Uint32(state[0:4]),
		binary.LittleEndian.Uint32(state[4:8]),
		binary.LittleEndian.Uint32(state[8:12]),
		binary.LittleEndian.Uint32(state[12:16]),
	}
}

func writeWords(state []byte, words [4]uint32) {
	for i, word := range words {
		binary.LittleEndian.PutUint32(state[4*i:], word)
	}
}

func (p parameters) KeyMixing(state []byte, key cipher.RoundKey) error {
	return bitops.XOR(state, key)
}

// #region LT
func linearTransform(words [4]uint32) [4]uint32 {
	x0, x1, x2, x3 := words[0], words[1], words[2], words[3]
	x0 = bits.RotateLeft32(x0, 13)
	x2 = bits.RotateLeft32(x2, 3)
	x1 ^= x0 ^ x2
	x3 ^= x2 ^ (x0 << 3)
	x1 = bits.RotateLeft32(x1, 1)
	x3 = bits.RotateLeft32(x3, 7)
	x0 ^= x1 ^ x3
	x2 ^= x3 ^ (x1 << 7)
	x0 = bits.RotateLeft32(x0, 5)
	x2 = bits.RotateLeft32(x2, 22)
	return [4]uint32{x0, x1, x2, x3}
}

func inverseLinearTransform(words [4]uint32) [4]uint32 {
	x0, x1, x2, x3 := words[0], words[1], words[2], words[3]
	x2 = bits.RotateLeft32(x2, -22)
	x0 = bits.RotateLeft32(x0, -5)
	x2 ^= x3 ^ (x1 << 7)
	x0 ^= x1 ^ x3
	x3 = bits.RotateLeft32(x3, -7)
	x1 = bits.RotateLeft32(x1, -1)
	x3 ^= x2 ^ (x0 << 3)
	x1 ^= x0 ^ x2
	x2 = bits.RotateLeft32(x2, -3)
	x0 = bits.RotateLeft32(x0, -13)
	return [4]uint32{x0, x1, x2, x3}
}

//#endregion LT
