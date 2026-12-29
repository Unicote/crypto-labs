package gf256

import (
	"errors"
	"fmt"
	"math/bits"
)

var (
	ErrReducibleModulus = errors.New("reducible degree-8 modulus")
	ErrZeroInverse      = errors.New("zero has no multiplicative inverse")
)

type Field struct{}

func (Field) Add(a, b byte) byte {
	return a ^ b
}

func (field Field) Multiply(a, b byte, modulus uint16) (byte, error) {
	if !field.IsIrreducible(modulus) {
		return 0, fmt.Errorf("%w: %#x", ErrReducibleModulus, modulus)
	}
	return multiply(a, b, modulus), nil
}

func (field Field) Inverse(a byte, modulus uint16) (byte, error) {
	if !field.IsIrreducible(modulus) {
		return 0, fmt.Errorf("%w: %#x", ErrReducibleModulus, modulus)
	}
	if a == 0 {
		return 0, ErrZeroInverse
	}
	result := byte(1)
	for exponent := 254; exponent != 0; exponent >>= 1 {
		if exponent&1 != 0 {
			result = multiply(result, a, modulus)
		}
		a = multiply(a, a, modulus)
	}
	return result, nil
}

func multiply(a, b byte, modulus uint16) byte {
	var result byte
	for b != 0 {
		if b&1 != 0 {
			result ^= a
		}
		highBit := a & 0b10000000
		a <<= 1
		if highBit != 0 {
			a ^= byte(modulus)
		}
		b >>= 1
	}
	return result
}

func (Field) IsIrreducible(modulus uint16) bool {
	if modulus < 0b1_0000_0000 || modulus > 0b1_1111_1111 || modulus&1 == 0 {
		return false
	}
	polynomial := modulus
	if bits.OnesCount16(polynomial)%2 == 0 {
		return false
	}
	for divisor := uint16(5); divisor < 1<<5; divisor += 2 {
		if bits.OnesCount16(divisor)%2 == 0 {
			continue
		}
		remainder := polynomial
		divisorLength := bits.Len16(divisor)
		for shift := bits.Len16(remainder) - divisorLength; shift >= 0; shift = bits.Len16(remainder) - divisorLength {
			remainder ^= divisor << shift
		}
		if remainder == 0 {
			return false
		}
	}
	return true
}

func (field Field) IrreducibleModuli() []uint16 {
	moduli := make([]uint16, 0, 30)
	for modulus := uint16(0x101); modulus <= 0x1ff; modulus += 2 {
		if field.IsIrreducible(modulus) {
			moduli = append(moduli, modulus)
		}
	}
	return moduli
}
