package tests

import (
	"math/big"
	"testing"

	"github.com/ariollex/crypto/internal/numtheory"
)

func TestPrimitiveRoots(t *testing.T) {
	for n := int64(2); n <= 200; n++ {
		modulus := big.NewInt(n)
		phi, err := numtheory.EulerFactorization(modulus)
		if err != nil {
			t.Fatal(err)
		}
		want := make(map[int64]bool)
		for g := int64(1); g < n; g++ {
			power := int64(1)
			for order := int64(1); order <= phi.Int64(); order++ {
				power = power * g % n
				if power == 1 {
					if order == phi.Int64() {
						want[g] = true
					}
					break
				}
			}
		}
		roots, err := numtheory.PrimitiveRoots(modulus)
		if err != nil {
			t.Fatal(err)
		}
		if len(roots) != len(want) {
			t.Fatalf("n=%d: got %d roots, want %d", n, len(roots), len(want))
		}
		for _, root := range roots {
			if !want[root.Int64()] {
				t.Fatalf("n=%d: unexpected or duplicate root %s", n, root)
			}
			delete(want, root.Int64())
		}
	}
}

func TestPrimitiveRootsLargeModuli(t *testing.T) {
	for _, n := range []int64{65537, 99991, 100000, 131071} {
		modulus := big.NewInt(n)
		roots, err := numtheory.PrimitiveRoots(modulus)
		if err != nil {
			t.Fatal(err)
		}
		phi, err := numtheory.EulerFactorization(modulus)
		if err != nil {
			t.Fatal(err)
		}
		count, err := numtheory.EulerFactorization(phi)
		if err != nil {
			t.Fatal(err)
		}
		if n == 100000 {
			count.SetInt64(0)
		}
		if int64(len(roots)) != count.Int64() {
			t.Errorf("n=%d: got %d roots, want %s", n, len(roots), count)
		}
	}
	if _, err := numtheory.PrimitiveRoots(big.NewInt(1)); err == nil {
		t.Error("invalid modulus accepted")
	}
}
