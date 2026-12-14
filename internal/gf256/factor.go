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
	switch polynomial.BitLen() {
	case 1: // The unit has no irreducible factors.
		return factors
	case 2:
		return append(factors, new(big.Int).Set(polynomial))
	}

	derivative := new(big.Int)
	for bit := 1; bit < polynomial.BitLen(); bit += 2 {
		derivative.SetBit(derivative, bit-1, polynomial.Bit(bit))
	}
	if derivative.Sign() == 0 {
		root := new(big.Int)
		for bit := 0; bit < polynomial.BitLen(); bit += 2 {
			root.SetBit(root, bit/2, polynomial.Bit(bit))
		}
		for _, term := range factor(root, nil) {
			factors = append(factors, term, new(big.Int).Set(term))
		}
		return factors
	}

	divisor := polynomialGCD(polynomial, derivative)
	if divisor.BitLen() == 1 {
		divisor = berlekampDivisor(polynomial)
		if divisor == nil {
			return append(factors, new(big.Int).Set(polynomial))
		}
	}
	quotient, _ := dividePolynomial(polynomial, divisor)
	return factor(quotient, factor(divisor, factors))
}

func berlekampDivisor(polynomial *big.Int) *big.Int {
	degree := polynomial.BitLen() - 1
	rows := make([]big.Int, degree)
	power := big.NewInt(1)
	var multiple big.Int
	for column := range degree {
		for row := 0; row < power.BitLen(); row++ {
			rows[row].SetBit(&rows[row], column, power.Bit(row))
		}
		rows[column].SetBit(&rows[column], column, rows[column].Bit(column)^1)
		power.Lsh(power, 2)
		for shift := power.BitLen() - polynomial.BitLen(); shift >= 0; shift = power.BitLen() - polynomial.BitLen() {
			power.Xor(power, multiple.Lsh(polynomial, uint(shift)))
		}
	}

	pivots := make([]int, 0, degree)
	for column := 1; column < degree; column++ {
		rank := len(pivots)
		pivot := rank
		for pivot < degree && rows[pivot].Bit(column) == 0 {
			pivot++
		}
		if pivot == degree {
			solution := new(big.Int)
			solution.SetBit(solution, column, 1)
			for row, pivotColumn := range pivots {
				solution.SetBit(solution, pivotColumn, rows[row].Bit(column))
			}
			return polynomialGCD(polynomial, solution)
		}
		rows[rank], rows[pivot] = rows[pivot], rows[rank]
		pivots = append(pivots, column)
		for row := range rows {
			if row != rank && rows[row].Bit(column) != 0 {
				rows[row].Xor(&rows[row], &rows[rank])
			}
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

func polynomialGCD(a, b *big.Int) *big.Int {
	for b.Sign() != 0 {
		_, remainder := dividePolynomial(a, b)
		a, b = b, remainder
	}
	return a
}
