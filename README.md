# Krystal

<p align="center">
  <img src="img/krystal.jpg" alt="Krystal Graph Topology Logo" width="600"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-1.21%2B-blue?style=for-the-badge&logo=go" alt="Go Version"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="MIT License"/>
  <img src="https://img.shields.io/badge/Encryption-XChaCha20--Poly1305-orange?style=for-the-badge&logo=shield" alt="Encryption"/>
</p>

**Krystal** is an experimental symmetric encryption and key derivation library written in Go. It combines graph topology theory with modern cryptographic standards (**Argon2id**, **HKDF-SHA256**, and **XChaCha20-Poly1305**) to derive cryptographic keys through high-speed integer graph traversals and memory-hard user passphrases.

---

## 🌟 Key Features

* **Topological Key Derivation:** Secrets are dynamically derived by traversing a directed, weighted graph using fast integer edge indices (`North`, `South`, `East`, `West`, `Up`, `Down`) with pre-allocated memory buffers.
* **Deterministic Graph Generation:** Supports generating identical, reproducible topological maps across different machines from a shared master seed via `NewDeterministicGraph`.
* **Argon2id Password Hardening:** Secures optional user passphrases using **Argon2id** with unique, randomly generated 16-byte salts per encryption to protect against GPU brute-force attacks.
* **HKDF-SHA256 Integration:** Uses standard RFC 5869 key derivation functions to securely extract and expand entropy from graph paths and stretched passwords.
* **Authenticated Encryption:** Leverages **XChaCha20-Poly1305** for high-security, authenticated symmetric encryption (AEAD).
* **Immutable & Lock-Free Concurrency:** Once initialized, the graph structure is completely immutable—allowing zero-overhead, lock-free parallel reads across multiple goroutines without mutex bottlenecks.
* **Graph Visualization & Persistence:** Includes built-in JSON serialization (`SaveToFile` / `LoadGraph`) and a DOT format exporter (`ToDot`) compatible with Graphviz.

---

## 📊 Performance Benchmarks

Measured on a standard development environment (1,000 nodes, 6 edges per node, 32-step paths):

| Operation | Execution Time per Op | Description |
| :--- | :--- | :--- |
| **Graph Creation** | ~2.18 ms | Initializing 1,000 nodes with randomized edges |
| **Key Generation** | ~14.65 µs | Building a random 32-step path ($O(1)$ access) |
| **Secret Derivation** | ~11.77 µs | Deriving key via HKDF-SHA256 from graph path |
| **Encryption** | ~15.88 µs | Encrypting a 69-byte payload (XChaCha20-Poly1305) |
| **Decryption** | ~7.10 µs | Decrypting and verifying payload authenticity |

---

## 📦 Installation

Ensure you have Go installed (version 1.21 or higher), then initialize your module and install Krystal dependencies:

```bash
go mod init your-project-name
go get golang.org/x/crypto/chacha20poly1305
go get golang.org/x/crypto/hkdf
go get golang.org/x/crypto/argon2
```

---

## 🚀 Usage Example

Here is a quick example showing how to create a deterministic graph from a shared seed, generate an integer path key, and encrypt/decrypt data with Argon2id password protection:

```go
package main

import (
	"fmt"
	"log"

	"krystal"
)

func main() {
	// 1. Create a deterministic graph from a shared master seed (30 nodes, 6 edges per node)
	masterSeed := []byte("shared-secret-master-seed-2026")
	graph, err := krystal.NewDeterministicGraph(masterSeed, 30, krystal.DefaultEdgeCount)
	if err != nil {
		log.Fatalf("Failed to create graph: %v", err)
	}

	// 2. Generate a random traversal key of 8 integer steps
	key, err := graph.GenerateKey(8)
	if err != nil {
		log.Fatalf("Failed to generate key: %v", err)
	}

	_, endNodeID, _ := graph.DeriveSecret(key)
	fmt.Printf("Graph initialized | Start Node: %d | Path: %v | Arrival Node: %d\n",
		key.StartNodeID, key.Path, endNodeID)

	// 3. Define secret message and password
	plaintext := []byte("Top-secret data protected by graph topology and Argon2id!")
	password := "my-secure-passphrase-2026"

	// 4. Encrypt using path + Argon2id password (automatically generates and prepends a random 16-byte salt)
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

*Krystal is an experimental educational project designed to explore key derivation concepts and graph data structures in Go. While it uses industry-standard primitives (Argon2id, HKDF, XChaCha20-Poly1305), custom topological key protocols should be thoroughly audited before being used in production environments.*

---

## 📄 License

This project is open-source under the terms of the [MIT License](LICENSE).