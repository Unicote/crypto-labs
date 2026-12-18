package numtheory

import (
	"errors"
	"math/big"
)

var ErrPrimitiveRootModulus = errors.New("modulus must be at least 2")

func PrimitiveRoot(n *big.Int) (*big.Int, error) {
	if n == nil || n.Cmp(two) < 0 {
		return nil, ErrPrimitiveRootModulus
	}
	primes, powers, err := factorize(n)
	if err != nil {
		return nil, err
	}
	switch len(primes) {
	case 1:
		if primes[0].Cmp(two) == 0 && powers[0] > 2 {
			return nil, nil
		}
	case 2:
		if primes[0].Cmp(two) != 0 || powers[0] != 1 {
			return nil, nil
		}
	default:
		return nil, nil
	}

	phi, err := EulerFactorization(n)
	if err != nil {
		return nil, err
	}
	divisors, _, err := factorize(phi)
	if err != nil {
		return nil, err
	}
	for w := big.NewInt(1); w.Cmp(n) < 0; w.Add(w, one) {
		if IsPrimitiveRoot(w, n, phi, divisors) {
			return w, nil
		}
	}
	return nil, nil
}

func IsPrimitiveRoot(w, n, phi *big.Int, primeDivisors []*big.Int) bool {
	if ModPow(new(big.Int).Set(w), phi, n).Cmp(one) != 0 {
		return false
	}
	for _, p := range primeDivisors {
		exponent := new(big.Int).Quo(phi, p)
		if ModPow(new(big.Int).Set(w), exponent, n).Cmp(one) == 0 {
			return false
		}
	}
	return true
}

func PrimitiveRoots(n *big.Int) ([]*big.Int, error) {
	w, err := PrimitiveRoot(n)
	if err != nil || w == nil {
		return nil, err
	}

	phi, err := EulerFactorization(n)
	if err != nil {
		return nil, err
	}

	var roots []*big.Int
	for i := big.NewInt(1); i.Cmp(phi) <= 0; i.Add(i, one) {
		if GCD(i, phi).Cmp(one) == 0 {
			roots = append(roots, ModPow(new(big.Int).Set(w), i, n))
		}
	}

	return roots, nil
}
