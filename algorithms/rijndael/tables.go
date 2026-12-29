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
	inverses, err := inverseElements(modulus)
	if err != nil {
		return nil, err
	}
	tables := new(roundTables)
	tables.forward = newSBox(&inverses)
	tables.inverse = newInverseSBox(&inverses)
	if err := tables.initProducts(modulus); err != nil {
		return nil, err
	}
	return tables, nil
}

func inverseElements(modulus uint16) ([256]byte, error) {
	field := gf256.Field{}
	var inverses [256]byte
	for i := 1; i < len(inverses); i++ {
		inverse, err := field.Inverse(byte(i), modulus)
		if err != nil {
			return inverses, err
		}
		inverses[i] = inverse
	}
	return inverses, nil
}

func newSBox(inverses *[256]byte) [256]byte {
	var box [256]byte
	for i, inverse := range inverses {
		box[i] = inverse ^ bits.RotateLeft8(inverse, 1) ^ bits.RotateLeft8(inverse, 2) ^ bits.RotateLeft8(inverse, 3) ^ bits.RotateLeft8(inverse, 4) ^ 0x63
	}
	return box
}

func newInverseSBox(inverses *[256]byte) [256]byte {
	var box [256]byte
	for i := range box {
		value := byte(i)
		box[i] = inverses[bits.RotateLeft8(value, 1)^bits.RotateLeft8(value, 3)^bits.RotateLeft8(value, 6)^0x05]
	}
	return box
}

func (tables *roundTables) initProducts(modulus uint16) error {
	field := gf256.Field{}
	for _, coefficient := range []byte{1, 2, 3, 9, 11, 13, 14} {
		for i := range tables.products[coefficient] {
			product, err := field.Multiply(coefficient, byte(i), modulus)
			if err != nil {
				return err
			}
			tables.products[coefficient][i] = product
		}
	}
	return nil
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
