package rijndael

import (
	"math/bits"
	"slices"

	"github.com/ariollex/crypto/internal/gf256"
)

var (
	MCStandard  = [4]byte{0x02, 0x01, 0x01, 0x03}
	IMCStandard = [4]byte{0x0e, 0x09, 0x0d, 0x0b}
)

type roundTables struct {
	forward, inverse [256]byte
	products         [15][256]byte
}

func newRoundTables(modulus uint16) (*roundTables, error) {
	field := gf256.Field{}
	tables := new(roundTables)
	var inverses [256]byte
	for i := 1; i < len(inverses); i++ {
		inverse, err := field.Inverse(byte(i), modulus)
		if err != nil {
			return nil, err
		}
		inverses[i] = inverse
	}
	for i, inverse := range inverses {
		tables.forward[i] = inverse ^ bits.RotateLeft8(inverse, 1) ^ bits.RotateLeft8(inverse, 2) ^ bits.RotateLeft8(inverse, 3) ^ bits.RotateLeft8(inverse, 4) ^ 0x63
		value := byte(i)
		tables.inverse[i] = inverses[bits.RotateLeft8(value, 1)^bits.RotateLeft8(value, 3)^bits.RotateLeft8(value, 6)^0x05]
	}

	for _, coefficient := range []byte{1, 2, 3, 9, 11, 13, 14} {
		for i := range tables.products[coefficient] {
			product, err := field.Multiply(coefficient, byte(i), modulus)
			if err != nil {
				return nil, err
			}
			tables.products[coefficient][i] = product
		}
	}
	return tables, nil
}

func (tables *roundTables) mixColumns(state []byte, polynomial [4]byte) {
	for column := range slices.Chunk(state, 4) {
		var product [4]byte
		for power, coefficient := range polynomial {
			multiples := &tables.products[coefficient]
			for degree, value := range column {
				product[(degree+power)%4] ^= multiples[value]
			}
		}
		copy(column, product[:])
	}
}
