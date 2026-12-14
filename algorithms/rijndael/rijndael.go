package rijndael

import (
	"fmt"

	"github.com/ariollex/crypto/internal/bitops"
	"github.com/ariollex/crypto/internal/cipher"
	"github.com/ariollex/crypto/internal/gf256"
	"github.com/ariollex/crypto/internal/spnetwork"
)

const AESModulus uint16 = 0x11b

var (
	ErrInvalidKeySize = spnetwork.ErrInvalidKeySize
	ErrNoRoundKeys    = spnetwork.ErrKeyNotSet
)

type Rijndael = spnetwork.Network

func NewRijndael(blockSize int, modulus uint16) (*Rijndael, error) {
	if !validSize(blockSize) {
		return nil, fmt.Errorf("%w: got %d bytes, want 16, 24 or 32", cipher.ErrInvalidBlockSize, blockSize)
	}
	if !(gf256.Field{}).IsIrreducible(modulus) {
		return nil, fmt.Errorf("%w: %#x", gf256.ErrReducibleModulus, modulus)
	}
	tables, err := newRoundTables(modulus)
	if err != nil {
		return nil, err
	}
	shifts := [4]int{0, 1, 2, 3}
	if blockSize == 32 {
		shifts = [4]int{0, 1, 3, 4}
	}
	config := parameters{
		blockSize: blockSize,
		rowShifts: shifts,
		tables:    tables,
	}
	return spnetwork.NewSPNetwork(config, config, blockSize)
}

func validSize(size int) bool {
	return size == 16 || size == 24 || size == 32
}

type parameters struct {
	blockSize int
	rowShifts [4]int
	tables    *roundTables
}

func (p parameters) ExpandKey(key cipher.RoundKey) ([]cipher.RoundKey, error) {
	if !validSize(len(key)) {
		return nil, fmt.Errorf("%w: got %d bytes, want 16, 24 or 32", ErrInvalidKeySize, len(key))
	}
	nk := len(key) / 4
	rounds := max(p.blockSize/4, nk) + 6
	schedule := make([]byte, (rounds+1)*p.blockSize)
	copy(schedule, key)

	rcon := byte(1)
	for word := nk; word < len(schedule)/4; word++ {
		offset := word * 4
		temp := [4]byte(schedule[offset-4 : offset])
		switch {
		case word%nk == 0:
			temp = [4]byte{temp[1], temp[2], temp[3], temp[0]}
			substituteBytes(temp[:], &p.tables.forward)
			temp[0] ^= rcon
			rcon = p.tables.products[2][rcon]
		case nk == 8 && word%nk == 4:
			substituteBytes(temp[:], &p.tables.forward)
		}
		for i, value := range temp {
			schedule[offset+i] = schedule[offset-4*nk+i] ^ value
		}
	}

	roundKeys := make([]cipher.RoundKey, rounds+1)
	for round := range roundKeys {
		start, end := round*p.blockSize, (round+1)*p.blockSize
		roundKeys[round] = schedule[start:end:end]
	}
	return roundKeys, nil
}

// region RoundOp

func (p parameters) SubBytes(state []byte, inverse bool) {
	box := &p.tables.forward
	if inverse {
		box = &p.tables.inverse
	}
	substituteBytes(state, box)
}

func (p parameters) MixColumns(state []byte, inverse bool) {
	polynomial := MCStandard
	if inverse {
		polynomial = IMCStandard
	}
	p.tables.mixColumns(state, polynomial)
}

func (p parameters) ShiftRows(state []byte, inverse bool) {
	columns := len(state) / 4
	var rotated [8]byte
	for row := 1; row < 4; row++ {
		shift := p.rowShifts[row]
		if inverse {
			shift = columns - shift
		}
		for column := range columns {
			rotated[column] = state[4*((column+shift)%columns)+row]
		}
		for column := range columns {
			state[4*column+row] = rotated[column]
		}
	}
}

func (p parameters) AddRoundKey(state []byte, key cipher.RoundKey) error {
	return bitops.XOR(state, key)
}

//endregion roundOp

func (p parameters) EncryptRound(state []byte, keys []cipher.RoundKey, round int) error {
	if round == 0 {
		if err := p.AddRoundKey(state, keys[0]); err != nil {
			return err
		}
	}

	p.SubBytes(state, false)
	p.ShiftRows(state, false)
	if round != len(keys)-2 {
		p.MixColumns(state, false)
	}
	return p.AddRoundKey(state, keys[round+1])
}

func (p parameters) DecryptRound(state []byte, keys []cipher.RoundKey, round int) error {
	if err := p.AddRoundKey(state, keys[round+1]); err != nil {
		return err
	}
	if round != len(keys)-2 {
		p.MixColumns(state, true)
	}
	p.ShiftRows(state, true)
	p.SubBytes(state, true)
	if round == 0 {
		return p.AddRoundKey(state, keys[0])
	}
	return nil
}

func substituteBytes(state []byte, table *[256]byte) {
	for i, value := range state {
		state[i] = table[value]
	}
}
