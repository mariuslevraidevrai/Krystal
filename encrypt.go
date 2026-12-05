package krystal

import (
	"crypto/rand"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
)

// Encrypt encrypts plaintext using the secret derived from the graph traversal.
func (g *Graph) Encrypt(key *key, plaintext []byte) ([]byte, error) {
	secret, _, err := g.DeriveSecret(key)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(secret)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

// EncryptWithPassword encrypts plaintext using the secret derived from the graph traversal combined with a password.
func (g *Graph) EncryptWithPassword(key *key, password string, plaintext []byte) ([]byte, error) {
	secret, _, err := g.DeriveSecretWithPassword(key, password)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(secret)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return aead.Seal(nonce, nonce, plaintext, nil), nil
}