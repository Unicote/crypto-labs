package tests

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/ariollex/crypto/algorithms/des"
	"github.com/ariollex/crypto/algorithms/diffiehellman"
	"github.com/ariollex/crypto/algorithms/rijndael"
	"github.com/ariollex/crypto/cipher"
)

func TestDiffieHellman(t *testing.T) {
	parameters := diffiehellman.Parameters{P: big.NewInt(23), G: big.NewInt(5)}
	alice, err := diffiehellman.NewParticipant(parameters)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := diffiehellman.NewParticipant(parameters)
	if err != nil {
		t.Fatal(err)
	}
	secretA, err := alice.SharedSecret(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	secretB, err := bob.SharedSecret(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if secretA.Cmp(secretB) != 0 {
		t.Fatal("shared secrets differ")
	}
	for _, public := range []*big.Int{nil, big.NewInt(0), big.NewInt(1), big.NewInt(22), big.NewInt(23)} {
		if _, err := alice.SharedSecret(public); err == nil {
			t.Errorf("accepted invalid public key %v", public)
		}
	}
	for _, size := range []int{8, 16, 24, 32} {
		keyA, err := diffiehellman.DeriveKey(secretA, size)
		if err != nil {
			t.Fatal(err)
		}
		keyB, err := diffiehellman.DeriveKey(secretB, size)
		if err != nil {
			t.Fatal(err)
		}
		if len(keyA) != size || !bytes.Equal(keyA, keyB) {
			t.Fatal("derived keys differ")
		}
		var algorithmA, algorithmB cipher.SymmetricAlgorithm
		if size == 8 {
			algorithmA, algorithmB = des.NewDES(), des.NewDES()
		} else {
			algorithmA, err = rijndael.NewRijndael(16, rijndael.AESModulus)
			if err != nil {
				t.Fatal(err)
			}
			algorithmB, err = rijndael.NewRijndael(16, rijndael.AESModulus)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := algorithmA.SetRoundKeys(keyA); err != nil {
			t.Fatal(err)
		}
		if err := algorithmB.SetRoundKeys(keyB); err != nil {
			t.Fatal(err)
		}
		plaintext := bytes.Repeat([]byte{0x42}, algorithmA.BlockSize())
		encrypted, err := algorithmA.EncryptBlock(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		decrypted, err := algorithmB.DecryptBlock(encrypted)
		if err != nil || !bytes.Equal(decrypted, plaintext) {
			t.Fatalf("decryption failed: %v", err)
		}
	}
}

func TestDiffieHellmanParameters(t *testing.T) {
	parameters, err := diffiehellman.GenerateParameters(32)
	if err != nil {
		t.Fatal(err)
	}
	if parameters.P.BitLen() != 32 {
		t.Fatal("incorrect modulus size")
	}
	if err := parameters.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []diffiehellman.Parameters{
		{P: big.NewInt(23), G: big.NewInt(4)},
		{P: big.NewInt(21), G: big.NewInt(2)},
		{P: big.NewInt(13), G: big.NewInt(2)},
		{},
	} {
		if err := invalid.Validate(); err == nil {
			t.Errorf("accepted invalid parameters %v", invalid)
		}
	}
}

func TestDiffieHellmanDeriveKey(t *testing.T) {
	secret := new(big.Int).Lsh(big.NewInt(1), 64)
	secret.Add(secret, big.NewInt(0x1234))
	key, err := diffiehellman.DeriveKey(secret, 8)
	if err != nil || !bytes.Equal(key, []byte{1, 1, 1, 1, 1, 1, 0x49, 0x68}) {
		t.Fatalf("unexpected key %x: %v", key, err)
	}
}
