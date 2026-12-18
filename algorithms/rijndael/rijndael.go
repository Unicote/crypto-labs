package rijndael

import (
	"fmt"

	"github.com/ariollex/crypto/internal/bitops"
	"github.com/ariollex/crypto/cipher"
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

func (p parameters) SubBytes(state []byte) {
	substituteBytes(state, &p.tables.forward)
}

func (p parameters) InverseSubBytes(state []byte) {
	substituteBytes(state, &p.tables.inverse)
}

func (p parameters) MixColumns(state []byte) {
	p.tables.mixColumns(state, MCStandard)
}

func (p parameters) InverseMixColumns(state []byte) {
	p.tables.mixColumns(state, IMCStandard)
}

func (p parameters) ShiftRows(state []byte) {
	p.shiftRows(state, false)
}

func (p parameters) InverseShiftRows(state []byte) {
	p.shiftRows(state, true)
}

func (p parameters) shiftRows(state []byte, inverse bool) {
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

func (p parameters) EncryptRound(state []byte, keys []cipher.RoundKey, roundNumber int) error {
	if roundNumber == 0 {
		if err := p.AddRoundKey(state, keys[0]); err != nil {
			return err
		}
	}

	p.SubBytes(state)
	p.ShiftRows(state)
	if roundNumber != len(keys)-2 {
		p.MixColumns(state)
	}
	return p.AddRoundKey(state, keys[roundNumber+1])
}

func (p parameters) DecryptRound(state []byte, keys []cipher.RoundKey, roundNumber int) error {
	if roundNumber == len(keys)-2 {
		if err := p.AddRoundKey(state, keys[roundNumber+1]); err != nil {
			return err
		}
	}
	p.InverseShiftRows(state)
	p.InverseSubBytes(state)
	if err := p.AddRoundKey(state, keys[roundNumber]); err != nil {
		return err
	}
	if roundNumber != 0 {
		p.InverseMixColumns(state)
	}
	return nil
}

func substituteBytes(state []byte, table *[256]byte) {
	for i, value := range state {
		state[i] = table[value]
	}
}
