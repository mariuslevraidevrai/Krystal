package krystal

import (
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Decrypt replays the key's path in the graph to recover the secret and decrypt the message.
func (g *Graph) Decrypt(key *Key, ciphertext []byte) ([]byte, error) {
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

// DecryptWithPassword extracts the Argon2id salt, replays the key's path combined with a password in the graph,
// recovers the secret, and decrypts the message.
func (g *Graph) DecryptWithPassword(key *Key, password string, ciphertext []byte) ([]byte, error) {
	dummySecret := make([]byte, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.NewX(dummySecret)
	if err != nil {
		return nil, err
	}

	minHeaderSize := 16 + aead.NonceSize() // 16 bytes salt + nonce size
	if len(ciphertext) < minHeaderSize {
		return nil, errors.New("invalid or truncated ciphertext")
	}

	pwdSalt := ciphertext[:16]
	remainder := ciphertext[16:]
	nonce := remainder[:aead.NonceSize()]
	encryptedData := remainder[aead.NonceSize():]

	secret, _, err := g.DeriveSecretWithPassword(key, password, pwdSalt)
	if err != nil {
		return nil, err
	}

	aead, err = chacha20poly1305.NewX(secret)
	if err != nil {
		return nil, err
	}

	return aead.Open(nil, nonce, encryptedData, nil)
}