package tests

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"

	"github.com/ariollex/crypto/algorithms/rijndael"
	"github.com/ariollex/crypto/internal/cipher"
	"github.com/ariollex/crypto/internal/cipher/modes"
	"github.com/ariollex/crypto/internal/cipher/paddings"
)

func TestRijndaelKnownAnswers(t *testing.T) {
	vectors := []struct {
		blockSize, keySize int
		sequentialKey      bool
		ciphertext         string
	}{
		{16, 16, true, "69c4e0d86a7b0430d8cdb78070b4c55a"},
		{16, 24, true, "dda97ca4864cdfe06eaf70a0ec0d7191"},
		{16, 32, true, "8ea2b7ca516745bfeafc49904b496089"},
		{24, 16, false, "a92732eb488d8bb98ecd8d95dc9c02e052f250ad369b3849"},
		{24, 24, false, "c6348be20007bac4a8bd62890c8147a2432e760e9a9f9ab8"},
		{24, 32, false, "17004e806faef168fc9cd56f98f070982075c70c8132b945"},
		{32, 16, false, "a693b288df7dae5b1757640276439230db77c4cd7a871e24d6162e54af434891"},
		{32, 24, false, "f927363ef5b3b4984a9eb9109844152ec167f08102644e3f9028070433df9f2a"},
		{32, 32, false, "c6227e7740b7e53b5cb77865278eab0726f62366d9aabad908936123a1fc8af3"},
	}
	for _, vector := range vectors {
		t.Run(fmt.Sprintf("block%d-key%d", vector.blockSize*8, vector.keySize*8), func(t *testing.T) {
			plain, key := make([]byte, vector.blockSize), make([]byte, vector.keySize)
			if vector.sequentialKey {
				for i := range key {
					key[i] = byte(i)
				}
				for i := range plain {
					plain[i] = byte(i * 0x11)
				}
			}
			expected, err := hex.DecodeString(vector.ciphertext)
			if err != nil {
				t.Fatal(err)
			}
			algorithm, err := rijndael.NewRijndael(vector.blockSize, rijndael.AESModulus)
			if err != nil {
				t.Fatal(err)
			}
			if err := algorithm.SetRoundKeys(key); err != nil {
				t.Fatal(err)
			}
			encrypted, err := algorithm.EncryptBlock(plain)
			if err != nil || !bytes.Equal(encrypted, expected) {
				t.Fatalf("EncryptBlock = %x, %v, want %x", encrypted, err, expected)
			}
			decrypted, err := algorithm.DecryptBlock(expected)
			if err != nil || !bytes.Equal(decrypted, plain) {
				t.Fatalf("DecryptBlock = %x, %v, want %x", decrypted, err, plain)
			}
		})
	}
}

func TestRijndaelRandomBytes(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 2026))
	for _, modulus := range []uint16{0x11b, 0x11d, 0x12b} {
		for _, blockSize := range []int{16, 24, 32} {
			algorithm, err := rijndael.NewRijndael(blockSize, modulus)
			if err != nil {
				t.Fatal(err)
			}
			for _, keySize := range []int{16, 24, 32} {
				key, iv := randomBytes(random, keySize), randomBytes(random, blockSize)
				for _, mode := range allModes {
					for _, padding := range allPaddings {
						name := fmt.Sprintf("mod%03x/block%d/key%d/%s/%s", modulus,
							blockSize*8, keySize*8, cipherModeName(mode), paddingName(padding))
						t.Run(name, func(t *testing.T) {
							context, err := cipher.NewContext(algorithm, key, mode, padding, ivFor(mode, iv))
							if err != nil {
								t.Fatal(err)
							}
							for _, size := range []int{0, blockSize, 3*blockSize + 5} {
								plain := randomBytes(random, size)
								if padding == paddings.Zeros && size > 0 {
									plain[size-1] |= 1
								}
								encrypted := receiveBytes(t, context.Encrypt(plain))
								decrypted := receiveBytes(t, context.Decrypt(encrypted))
								if !bytes.Equal(decrypted, plain) {
									t.Fatalf("size %d: got %x, want %x", size, decrypted, plain)
								}
							}
						})
					}
				}
			}
		}
	}
}

func TestRijndaelFiles(t *testing.T) {
	cases := []struct {
		name               string
		blockSize, keySize int
		modulus            uint16
		mode               modes.Mode
		padding            paddings.Mode
	}{
		{"sample.txt", 16, 24, 0x11b, modes.ECB, paddings.Zeros},
		{"sample.png", 24, 32, 0x11d, modes.CBC, paddings.PKCS7},
		{"sample.mp3", 32, 16, 0x12b, modes.CTR, paddings.ANSIX923},
		{"sample.mp4", 24, 24, 0x11d, modes.RandomDelta, paddings.ISO10126},
	}
	random := rand.New(rand.NewPCG(3, 2027))
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			algorithm, err := rijndael.NewRijndael(test.blockSize, test.modulus)
			if err != nil {
				t.Fatal(err)
			}
			key, iv := randomBytes(random, test.keySize), randomBytes(random, test.blockSize)
			context, err := cipher.NewContext(algorithm, key, test.mode, test.padding, ivFor(test.mode, iv))
			if err != nil {
				t.Fatal(err)
			}

			dir := t.TempDir()
			input := filepath.Join("testdata", test.name)
			encrypted, decrypted := filepath.Join(dir, "encrypted"), filepath.Join(dir, "decrypted")
			receiveBytes(t, context.EncryptFile(input, encrypted))
			receiveBytes(t, context.DecryptFile(encrypted, decrypted))

			original, err := os.ReadFile(input)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := os.ReadFile(decrypted)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(original, restored) {
				t.Fatal("decrypted file differs from the original")
			}
		})
	}
}
