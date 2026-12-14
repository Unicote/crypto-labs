package tests

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/ariollex/crypto/algorithms/serpent"
)

func TestSerpentNESSIE(t *testing.T) {
	plaintext := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	vectors := []struct {
		name       string
		keySize    int
		ciphertext string
	}{
		{"128", 16, "563e2cf8740a27c164804560391e9b27"},
		{"192", 24, "6ab816c82de53b93005008afa2246a02"},
		{"256", 32, "2868b7a2d28ecd5e4fdefac3c4330074"},
	}
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			key := make([]byte, vector.keySize)
			for i := range key {
				key[i] = byte(i)
			}
			ciphertext, err := hex.DecodeString(vector.ciphertext)
			if err != nil {
				t.Fatal(err)
			}
			algorithm, err := serpent.NewSerpent()
			if err != nil {
				t.Fatal(err)
			}
			if err := algorithm.SetRoundKeys(key); err != nil {
				t.Fatal(err)
			}
			encrypted, err := algorithm.EncryptBlock(plaintext)
			if err != nil || !bytes.Equal(encrypted, ciphertext) {
				t.Fatalf("EncryptBlock = %x, %v, want %x", encrypted, err, ciphertext)
			}
			decrypted, err := algorithm.DecryptBlock(ciphertext)
			if err != nil || !bytes.Equal(decrypted, plaintext) {
				t.Fatalf("DecryptBlock = %x, %v, want %x", decrypted, err, plaintext)
			}
		})
	}
}
