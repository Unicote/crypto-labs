package tests

import (
	"errors"
	"math/big"
	"testing"

	"github.com/ariollex/crypto/internal/gf256"
)

func TestGF256(t *testing.T) {
	field := gf256.Field{}
	if sum := field.Add(0x57, 0x83); sum != 0xd4 {
		t.Fatalf("sum = %02x, want d4", sum)
	}
	if product, err := field.Multiply(0x57, 0x83, 0x11b); err != nil || product != 0xc1 {
		t.Fatalf("product = %02x, %v, want c1", product, err)
	}

	moduli := field.IrreducibleModuli()
	if len(moduli) != 30 {
		t.Fatalf("irreducible modulus count = %d, want 30", len(moduli))
	}
	for modulus := 0; modulus < 256; modulus++ {
		polynomial := 0x100 | int64(modulus)
		factors, err := field.Factor(big.NewInt(polynomial))
		if err != nil {
			t.Fatalf("Factor(%#x): %v", polynomial, err)
		}
		if got, want := field.IsIrreducible(uint16(polynomial)), len(factors) == 1; got != want {
			t.Fatalf("polynomial %#x: IsIrreducible = %t, factors = %v", polynomial, got, factors)
		}
	}
	for _, modulus := range moduli {
		for value := 1; value <= 255; value++ {
			inverse, err := field.Inverse(byte(value), modulus)
			if err != nil {
				t.Fatalf("Inverse(%02x, %02x): %v", value, modulus, err)
			}
			product, err := field.Multiply(byte(value), inverse, modulus)
			if err != nil || product != 1 {
				t.Fatalf("modulus %02x: %02x * %02x = %02x, %v", modulus, value, inverse, product, err)
			}
		}
	}
	if _, err := field.Multiply(1, 1, 0x101); !errors.Is(err, gf256.ErrReducibleModulus) {
		t.Fatalf("Multiply with reducible modulus: %v", err)
	}
	if _, err := field.Inverse(1, 0x101); !errors.Is(err, gf256.ErrReducibleModulus) {
		t.Fatalf("Inverse with reducible modulus: %v", err)
	}
	if _, err := field.Inverse(0, 0x11b); !errors.Is(err, gf256.ErrZeroInverse) {
		t.Fatalf("Inverse of zero: %v", err)
	}
}

func TestBinaryPolynomialFactorization(t *testing.T) {
	field := gf256.Field{}
	want := []int64{2, 3, 3, 7, 7, 0x11b, 0x11d}
	for range 8 {
		want = append(want, 0x11d)
	}

	polynomial := big.NewInt(1)
	for _, factor := range want {
		var product, shifted big.Int
		for bit := 0; bit < 9; bit++ {
			if factor&(1<<bit) != 0 {
				product.Xor(&product, shifted.Lsh(polynomial, uint(bit)))
			}
		}
		polynomial.Set(&product)
	}
	original := new(big.Int).Set(polynomial)
	factors, err := field.Factor(polynomial)
	if err != nil || len(factors) != len(want) {
		t.Fatalf("Factor(%x) = %v, %v, want %v", polynomial, factors, err, want)
	}
	wantCounts := make(map[int64]int)
	for _, factor := range want {
		wantCounts[factor]++
	}
	for _, factor := range factors {
		if !factor.IsInt64() || wantCounts[factor.Int64()] == 0 {
			t.Fatalf("Factor(%x) = %v, want factors %v", polynomial, factors, want)
		}
		wantCounts[factor.Int64()]--
	}
	if polynomial.Cmp(original) != 0 {
		t.Fatal("Factor modified its input")
	}
	if factors, err := field.Factor(big.NewInt(1)); err != nil || len(factors) != 0 {
		t.Fatalf("Factor(1) = %v, %v", factors, err)
	}
	if _, err := field.Factor(big.NewInt(0)); !errors.Is(err, gf256.ErrInvalidPolynomial) {
		t.Fatalf("Factor(0): %v", err)
	}
}
