package krystal

import (
	"crypto/rand"
	"io"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Encrypt encrypts plaintext using the secret derived from the graph traversal.
func (g *Graph) Encrypt(key *Key, plaintext []byte) ([]byte, error) {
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
func (g *Graph) EncryptWithPassword(key *Key, password string, plaintext []byte) ([]byte, error) {
	if password == "" {
    	return nil, errors.New("password cannot be empty")
	}

	pwdSalt := make([]byte, 16)
	if _, err := rand.Read(pwdSalt); err != nil {
		return nil, err
	}

	secret, _, err := g.DeriveSecretWithPassword(key, password, pwdSalt)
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

	ciphertext := aead.Seal(nil, nonce, plaintext, nil)

	// Package structure: [pwdSalt (16 bytes) | nonce (24 bytes) | ciphertext]
	result := make([]byte, 0, len(pwdSalt)+len(nonce)+len(ciphertext))
	result = append(result, pwdSalt...)
	result = append(result, nonce...)
	result = append(result, ciphertext...)

	return result, nil
}