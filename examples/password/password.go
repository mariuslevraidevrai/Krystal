package main

import (
	"fmt"
	"log"

	"krystal"
)

func main() {
	graph, err := krystal.NewDefaultRandomGraph(30)
	if err != nil {
		log.Fatalf("Failed to create graph: %v", err)
	}

	key, err := graph.GenerateKey(8)
	if err != nil {
		log.Fatalf("Failed to generate key: %v", err)
	}

	_, endNodeID, _ := graph.DeriveSecret(key)
	fmt.Printf("Graph initialized | Start Node: %d | Path: %v | Arrival Node: %d\n\n",
		key.StartNodeID, key.Path, endNodeID)

	plaintext := []byte("Top-secret data protected by graph topology and a password!")
	password := "my-secure-passphrase-2026"

	ciphertext, err := graph.EncryptWithPassword(key, password, plaintext)
	if err != nil {
		log.Fatalf("Encryption failed: %v", err)
	}
	fmt.Printf("Encrypted ciphertext (hex): %x\n\n", ciphertext)

	_, err = graph.DecryptWithPassword(key, "wrong-password", ciphertext)
	if err != nil {
		fmt.Printf("Expected failure with wrong password: %v\n", err)
	}

	decrypted, err := graph.DecryptWithPassword(key, password, ciphertext)
	if err != nil {
		log.Fatalf("Decryption failed: %v", err)
	}
	fmt.Printf("Successfully decrypted plaintext: %s\n", string(decrypted))
}