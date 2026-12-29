package gf256

import (
	"errors"
	"math/big"
)

var ErrInvalidPolynomial = errors.New("polynomial must be positive")

func (Field) Factor(polynomial *big.Int) ([]*big.Int, error) {
	if polynomial == nil || polynomial.Sign() <= 0 {
		return nil, ErrInvalidPolynomial
	}
	return factor(polynomial, nil), nil
}

func factor(polynomial *big.Int, factors []*big.Int) []*big.Int {
	if polynomial.BitLen() <= 1 {
		return factors
	}
	divisor := findDivisor(polynomial)
	if divisor == nil {
		return append(factors, new(big.Int).Set(polynomial))
	}
	quotient, _ := dividePolynomial(polynomial, divisor)
	return factor(quotient, factor(divisor, factors))
}

func findDivisor(polynomial *big.Int) *big.Int {
	one := big.NewInt(1)
	for divisor := big.NewInt(2); divisor.BitLen()-1 <= (polynomial.BitLen()-1)/2; divisor.Add(divisor, one) {
		_, remainder := dividePolynomial(polynomial, divisor)
		if remainder.Sign() == 0 {
			return divisor
		}
	}
	return nil
}

func dividePolynomial(dividend, divisor *big.Int) (quotient, remainder *big.Int) {
	quotient, remainder = new(big.Int), new(big.Int).Set(dividend)
	var multiple big.Int
	for shift := remainder.BitLen() - divisor.BitLen(); shift >= 0; shift = remainder.BitLen() - divisor.BitLen() {
		quotient.SetBit(quotient, shift, 1)
		remainder.Xor(remainder, multiple.Lsh(divisor, uint(shift)))
	}
	return quotient, remainder
}

