package main

import (
	"fmt"
	"log"
	"time"

	"krystal"
)

func main() {
	nodeCount := 1000
	edgesPerNode := 6
	steps := 32

	// 1. Measure Graph Generation
	start := time.Now()
	g, err := krystal.NewRandomGraph(nodeCount, edgesPerNode)
	if err != nil {
		log.Fatalf("failed to create graph: %v", err)
	}
	durationGraph := time.Since(start)
	fmt.Printf("[Graph Creation] Generated %d nodes with %d edges in %v\n", nodeCount, edgesPerNode, durationGraph)

	// 2. Measure Key Generation
	start = time.Now()
	key, err := g.GenerateKey(steps)
	if err != nil {
		log.Fatalf("failed to generate key: %v", err)
	}
	durationKey := time.Since(start)
	fmt.Printf("[Key Generation] Generated path of %d steps in %v\n", steps, durationKey)

	// 3. Measure Secret Derivation
	start = time.Now()
	_, _, err = g.DeriveSecret(key)
	if err != nil {
		log.Fatalf("failed to derive secret: %v", err)
	}
	durationDerive := time.Since(start)
	fmt.Printf("[Secret Derivation] Derived secret via HKDF in %v\n", durationDerive)

	// 4. Measure Encryption
	plaintext := []byte("This is a high-speed performance test message for Krystal encryption.")
	start = time.Now()
	ciphertext, err := g.Encrypt(key, plaintext)
	if err != nil {
		log.Fatalf("encryption failed: %v", err)
	}
	durationEncrypt := time.Since(start)
	fmt.Printf("[Encryption] Encrypted %d bytes in %v\n", len(plaintext), durationEncrypt)

	// 5. Measure Decryption
	start = time.Now()
	_, err = g.Decrypt(key, ciphertext)
	if err != nil {
		log.Fatalf("decryption failed: %v", err)
	}
	durationDecrypt := time.Since(start)
	fmt.Printf("[Decryption] Decrypted message successfully in %v\n", durationDecrypt)

	fmt.Println("Demo Completed Successfully")
}