# Krystal

<p align="center">
  <img src="img/krystal.jpg" alt="Krystal Graph Topology Logo" width="600"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.21%2B-blue?style=for-the-badge&logo=go" alt="Go Version"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT License"/>
  <img src="https://img.shields.io/badge/Encryption-XChaCha20--Poly1305-orange?style=for-the-badge&logo=shield" alt="Encryption"/>
</p>

**Krystal** is an experimental symmetric encryption and key derivation library written in Go. It combines graph topology theory with robust cryptographic standards (**HKDF-SHA256** and **XChaCha20-Poly1305**) to derive cryptographic keys through custom graph traversals and user passphrases.

---

## 🌟 Key Features

* **Topological Key Derivation:** Secrets are not static random strings; they are derived dynamically by traversing a directed weighted graph (the map).
* **HKDF-SHA256 Integration:** Uses standard RFC 5869 key derivation functions to securely extract and expand entropy from graph paths and optional passwords.
* **Authenticated Encryption:** Leverages **XChaCha20-Poly1305** for high-security, authenticated symmetric encryption (AEAD).
* **Thread-Safe Architecture:** Fully concurrency-safe using `sync.RWMutex` to allow parallel secret derivations and encryptions.
* **Graph Visualization:** Built-in DOT format exporter (`ToDot`) compatible with Graphviz to visually render the cryptographic maze.

---

## 📦 Installation

Ensure you have Go installed (version 1.21 or higher), then initialize your module and install Krystal dependencies:

```bash
go mod init your-project-name
go get golang.org/x/crypto/chacha20poly1305
go get golang.org/x/crypto/hkdf
```

---

## 🚀 Usage Example

Here is a quick example of how to initialize a graph, generate a path key, and encrypt/decrypt messages combining the graph traversal and a password:

```go
package main

import (
	"fmt"
	"log"
	"krystal"
)

func main() {
	// 1. Create a random graph using default labels (NORTH, SOUTH, EAST, WEST, UP, DOWN)
	graph, err := krystal.NewDefaultRandomGraph(30)
	if err != nil {
		log.Fatalf("Failed to create graph: %v", err)
	}

	// 2. Generate a random traversal key of 8 steps
	key, err := graph.GenerateKey(8)
	if err != nil {
		log.Fatalf("Failed to generate key: %v", err)
	}

	_, endNodeID, _ := graph.DeriveSecret(key)
	fmt.Printf("Graph initialized | Start Node: %d | Path: %v | Arrival Node: %d\n",
		key.StartNodeID, key.Path, endNodeID)

	// 3. Define secret message and password
	plaintext := []byte("Top-secret data protected by graph topology and a password!")
	password := "my-secure-passphrase-2026"

	// 4. Encrypt using path + password
	ciphertext, err := graph.EncryptWithPassword(key, password, plaintext)
	if err != nil {
		log.Fatalf("Encryption failed: %v", err)
	}
	fmt.Printf("Encrypted ciphertext (hex): %x\n", ciphertext)

	// 5. Decrypt successfully with the correct path and password
	decrypted, err := graph.DecryptWithPassword(key, password, ciphertext)
	if err != nil {
		log.Fatalf("Decryption failed: %v", err)
	}
	fmt.Printf("Successfully decrypted plaintext: %s\n", string(decrypted))
}
```

---

## ⚠️ Disclaimer

*Krystal is an experimental educational project designed to explore key derivation concepts and graph data structures in Go. While it uses industry-standard primitives (HKDF, XChaCha20-Poly1305), custom topological key protocols should be thoroughly audited before being used in production environments.*

---

## 📄 License

This project is open-source under the terms of the [MIT License](LICENSE).