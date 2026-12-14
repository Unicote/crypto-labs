package tests

import (
	"bytes"
	"testing"

	"github.com/ariollex/crypto/algorithms/rc5"
)

func TestRC5KnownAnswers(t *testing.T) {
	vectors := []struct {
		name             string
		wordBits, rounds int
		key, plaintext   string
		ciphertext       string
	}{
		{"Rivest/1", 32, 12, "00000000000000000000000000000000", "0000000000000000", "21a5dbee154b8f6d"},
		{"Rivest/2", 32, 12, "915f4619be41b2516355a50110a9ce91", "21a5dbee154b8f6d", "f7c013ac5b2b8952"},
		{"Rivest/3", 32, 12, "783348e75aeb0f2fd7b169bb8dc16787", "f7c013ac5b2b8952", "2f42b3b70369fc92"},
		{"Rivest/4", 32, 12, "dc49db1375a5584f6485b413b5f12baf", "2f42b3b70369fc92", "65c178b284d197cc"},
		{"Rivest/5", 32, 12, "5269f149d41ba0152497574d7f153125", "65c178b284d197cc", "eb44e415da319824"},
		{"Krovetz/16", 16, 16, "0001020304050607", "00010203", "23a8d72e"},
		{"Krovetz/32", 32, 20, "000102030405060708090a0b0c0d0e0f", "0001020304050607", "2a0edc0e9431ff73"},
		{"Krovetz/64", 64, 24, "000102030405060708090a0b0c0d0e0f1011121314151617", "000102030405060708090a0b0c0d0e0f", "a46772820edbce0235abea32ae7178da"},
		{"RFC2040/empty-key", 32, 0, "", "0000000000000000", "7a7bba4d79111d1e"},
	}
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			algorithm, err := rc5.NewRC5(vector.wordBits, vector.rounds)
			if err != nil {
				t.Fatal(err)
			}
			if err := algorithm.SetRoundKeys(decodeHex(t, vector.key)); err != nil {
				t.Fatal(err)
			}
			plaintext := decodeHex(t, vector.plaintext)
			ciphertext := decodeHex(t, vector.ciphertext)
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
