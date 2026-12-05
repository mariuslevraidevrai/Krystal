package krystal

import (
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Decrypt replays the key's path in the graph to recover the secret and decrypt the message.
func (g *Graph) Decrypt(key *key, ciphertext []byte) ([]byte, error) {
	secret, _, err := g.DeriveSecret(key)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(secret)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < aead.NonceSize() {
		return nil, errors.New("invalid or truncated ciphertext")
	}

	nonce, encryptedData := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]
	return aead.Open(nil, nonce, encryptedData, nil)
}

// DecryptWithPassword replays the key's path combined with a password in the graph to recover the secret and decrypt the message.
func (g *Graph) DecryptWithPassword(key *key, password string, ciphertext []byte) ([]byte, error) {
	secret, _, err := g.DeriveSecretWithPassword(key, password)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(secret)
	if err != nil {
		return nil, err
	}

	if len(ciphertext) < aead.NonceSize() {
		return nil, errors.New("invalid or truncated ciphertext")
	}

	nonce, encryptedData := ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():]
	return aead.Open(nil, nonce, encryptedData, nil)
}