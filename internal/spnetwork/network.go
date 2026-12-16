package spnetwork

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/ariollex/crypto/internal/cipher"
)

var (
	ErrInvalidKeySize = errors.New("invalid key size")
	ErrKeyNotSet      = errors.New("SP network round keys have not been set")
)

type Round interface {
	EncryptRound(state []byte, keys []cipher.RoundKey, round int) error
	DecryptRound(state []byte, keys []cipher.RoundKey, round int) error
}

type Network struct {
	keyExpander cipher.KeyExpander
	round       Round
	blockSize   int
	roundKeys   []cipher.RoundKey
}

var (
	_ cipher.SymmetricAlgorithm = (*Network)(nil)
	_ cipher.KeyExpander        = (*Network)(nil)
)

func NewSPNetwork(keyExpander cipher.KeyExpander, round Round, blockSize int) (*Network, error) {
	if keyExpander == nil {
		return nil, errors.New("key expander is nil")
	}
	if round == nil {
		return nil, errors.New("round is nil")
	}
	if blockSize <= 0 {
		return nil, fmt.Errorf("%w: got %d bytes", cipher.ErrInvalidBlockSize, blockSize)
	}
	return &Network{keyExpander: keyExpander, round: round, blockSize: blockSize}, nil
}

func (n *Network) BlockSize() int {
	return n.blockSize
}

func (n *Network) ExpandKey(key cipher.RoundKey) ([]cipher.RoundKey, error) {
	return n.keyExpander.ExpandKey(key)
}

func (n *Network) SetRoundKeys(key cipher.RoundKey) error {
	keys, err := n.ExpandKey(key)
	if err != nil {
		return err
	}
	if len(keys) < 2 {
		return fmt.Errorf("SP network needs an initial key and at least one round key, got %d keys", len(keys))
	}
	for i, key := range keys {
		if len(key) != n.blockSize {
			return fmt.Errorf("%w: round key %d has %d bytes, want %d", ErrInvalidKeySize, i, len(key), n.blockSize)
		}
	}
	n.roundKeys = keys
	return nil
}

func (n *Network) EncryptBlock(block []byte) ([]byte, error) {
	keys, err := n.keysForBlock(block)
	if err != nil {
		return nil, err
	}
	state := bytes.Clone(block)
	for round := 0; round < len(keys)-1; round++ {
		if err = n.round.EncryptRound(state, keys, round); err != nil {
			return nil, err
		}
	}
	return state, nil
}

func (n *Network) DecryptBlock(block []byte) ([]byte, error) {
	keys, err := n.keysForBlock(block)
	if err != nil {
		return nil, err
	}
	state := bytes.Clone(block)
	for round := len(keys) - 2; round >= 0; round-- {
		if err := n.round.DecryptRound(state, keys, round); err != nil {
			return nil, err
		}
	}
	return state, nil
}

func (n *Network) keysForBlock(block []byte) ([]cipher.RoundKey, error) {
	if err := n.checkBlockSize(block); err != nil {
		return nil, err
	}
	keys := n.roundKeys
	if keys == nil {
		return nil, ErrKeyNotSet
	}
	return keys, nil
}

func (n *Network) checkBlockSize(block []byte) error {
	if len(block) != n.blockSize {
		return fmt.Errorf("%w: got %d bytes, want %d", cipher.ErrInvalidBlockSize, len(block), n.blockSize)
	}
	return nil
}
