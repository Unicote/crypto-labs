package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ariollex/crypto/algorithms/des"
	"github.com/ariollex/crypto/algorithms/diffiehellman"
	"github.com/ariollex/crypto/algorithms/rijndael"
	"github.com/ariollex/crypto/cipher"
)

const dhChunkSize = 64 * 1024

type dhOffer struct {
	Parameters diffiehellman.Parameters
	PublicKey  *big.Int
}

type dhFile struct {
	Name string
	IV   []byte
	Size int64
}

func dhAlgorithm(name string, keyBits int) (cipher.SymmetricAlgorithm, int, error) {
	switch name {
	case "DES":
		if keyBits != 0 && keyBits != 56 && keyBits != 64 {
			return nil, 0, fmt.Errorf("DES requires a 56-bit key (64 bits with parity)")
		}
		return des.NewDES(), 8, nil
	case "Rijndael":
		if keyBits == 0 {
			keyBits = 128
		}
		if keyBits != 128 && keyBits != 192 && keyBits != 256 {
			return nil, 0, fmt.Errorf("Rijndael requires a 128, 192 or 256-bit key")
		}
		algorithm, err := rijndael.NewRijndael(16, rijndael.AESModulus)
		return algorithm, keyBits / 8, err
	default:
		return nil, 0, fmt.Errorf("Diffie-Hellman demo supports DES and Rijndael")
	}
}

func runDHDemo(name string, bits, keyBits int) error {
	if _, _, err := dhAlgorithm(name, keyBits); err != nil {
		return err
	}
	if bits < 17 {
		return diffiehellman.ErrInvalidParameters
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	toAlice, fromBob, err := os.Pipe()
	if err != nil {
		return err
	}
	defer toAlice.Close()
	defer fromBob.Close()
	toBob, fromAlice, err := os.Pipe()
	if err != nil {
		return err
	}
	defer toBob.Close()
	defer fromAlice.Close()

	newProcess := func(role string, input, output *os.File) *exec.Cmd {
		process := exec.Command(executable, "-dh-role", role, "-alg", name, "-dh-bits", strconv.Itoa(bits), "-dh-key-bits", strconv.Itoa(keyBits))
		process.Stdin, process.Stdout, process.Stderr = input, output, os.Stdout
		return process
	}
	alice := newProcess("alice", toAlice, fromAlice)
	bob := newProcess("bob", toBob, fromBob)
	if err := alice.Start(); err != nil {
		return err
	}
	if err := bob.Start(); err != nil {
		_ = alice.Process.Kill()
		_ = alice.Wait()
		return err
	}
	for _, pipe := range []*os.File{toAlice, fromAlice, toBob, fromBob} {
		_ = pipe.Close()
	}
	aliceErr := alice.Wait()
	bobErr := bob.Wait()
	if aliceErr != nil || bobErr != nil {
		return fmt.Errorf("Diffie-Hellman demo failed: Alice: %v; Bob: %v", aliceErr, bobErr)
	}
	return nil
}

func runDHParticipant(role, name string, bits, keyBits int, input io.Reader, output, log io.Writer) error {
	algorithm, size, err := dhAlgorithm(name, keyBits)
	if err != nil {
		return err
	}
	decoder, encoder := json.NewDecoder(input), json.NewEncoder(output)
	switch role {
	case "alice":
		parameters, err := diffiehellman.GenerateParameters(bits)
		if err != nil {
			return err
		}
		alice, err := diffiehellman.NewParticipant(parameters)
		if err != nil {
			return err
		}
		public := alice.PublicKey()
		fmt.Fprintf(log, "Alice (PID %d): p=%s\ng=%s\nA=%s\n", os.Getpid(), parameters.P, parameters.G, public)
		if err := encoder.Encode(dhOffer{parameters, public}); err != nil {
			return err
		}
		var bobPublic *big.Int
		if err := decoder.Decode(&bobPublic); err != nil {
			return err
		}
		secret, err := alice.SharedSecret(bobPublic)
		if err != nil {
			return err
		}
		key, err := diffiehellman.DeriveKey(secret, size)
		if err != nil {
			return err
		}
		fmt.Fprintf(log, "Alice: symmetric key = %x\n", key)
		return sendDHFiles(encoder, algorithm, key, log)
	case "bob":
		var offer dhOffer
		if err := decoder.Decode(&offer); err != nil {
			return err
		}
		bob, err := diffiehellman.NewParticipant(offer.Parameters)
		if err != nil {
			return err
		}
		public := bob.PublicKey()
		secret, err := bob.SharedSecret(offer.PublicKey)
		if err != nil {
			return err
		}
		key, err := diffiehellman.DeriveKey(secret, size)
		if err != nil {
			return err
		}
		fmt.Fprintf(log, "Bob (PID %d): B=%s\nBob: symmetric key = %x\n", os.Getpid(), public, key)
		if err := encoder.Encode(public); err != nil {
			return err
		}
		return receiveDHFiles(decoder, algorithm, key, log)
	default:
		return fmt.Errorf("unknown Diffie-Hellman role %q", role)
	}
}

func sendDHFiles(encoder *json.Encoder, algorithm cipher.SymmetricAlgorithm, key []byte, log io.Writer) error {
	entries, err := os.ReadDir(samplesDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(encryptedDir, 0o755); err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		iv := make([]byte, algorithm.BlockSize())
		if _, err := rand.Read(iv); err != nil {
			return err
		}
		context, err := cipher.NewContext(algorithm, key, cipher.CBC, cipher.PKCS7, iv)
		if err != nil {
			return err
		}
		path := filepath.Join(encryptedDir, entry.Name()+encryptedExt)
		if err := (<-context.EncryptFile(filepath.Join(samplesDir, entry.Name()), path)).Err; err != nil {
			return err
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		info, err := file.Stat()
		if err == nil {
			err = encoder.Encode(dhFile{Name: entry.Name(), IV: iv, Size: info.Size()})
		}
		if err == nil {
			buffer := make([]byte, dhChunkSize)
			for {
				count, readErr := file.Read(buffer)
				if count > 0 {
					if err = encoder.Encode(buffer[:count]); err != nil {
						break
					}
				}
				if readErr == io.EOF {
					break
				}
				if readErr != nil {
					err = readErr
					break
				}
			}
		}
		closeErr := file.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		fmt.Fprintf(log, "Alice: sent %s\n", entry.Name())
	}
	return encoder.Encode(dhFile{})
}

func receiveDHFiles(decoder *json.Decoder, algorithm cipher.SymmetricAlgorithm, key []byte, log io.Writer) error {
	if err := os.MkdirAll(decryptedDir, 0o755); err != nil {
		return err
	}
	for {
		var file dhFile
		if err := decoder.Decode(&file); err != nil {
			return err
		}
		if file.Name == "" {
			return nil
		}
		if filepath.Base(file.Name) != file.Name || file.Name == "." || file.Name == ".." || file.Size <= 0 {
			return fmt.Errorf("invalid file metadata")
		}
		context, err := cipher.NewContext(algorithm, key, cipher.CBC, cipher.PKCS7, file.IV)
		if err != nil {
			return err
		}
		if err := receiveDHFile(decoder, context, file); err != nil {
			return err
		}
		fmt.Fprintf(log, "Bob: received %s\n", file.Name)
	}
}

func receiveDHFile(decoder *json.Decoder, context *cipher.Context, metadata dhFile) error {
	file, err := os.CreateTemp(decryptedDir, ".dh-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	remaining := metadata.Size
	for remaining > 0 {
		var chunk []byte
		if err = decoder.Decode(&chunk); err != nil {
			break
		}
		if len(chunk) == 0 || len(chunk) > dhChunkSize || int64(len(chunk)) > remaining {
			err = fmt.Errorf("invalid encrypted file chunk")
			break
		}
		if _, err = file.Write(chunk); err != nil {
			break
		}
		remaining -= int64(len(chunk))
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return (<-context.DecryptFile(file.Name(), filepath.Join(decryptedDir, metadata.Name))).Err
}
