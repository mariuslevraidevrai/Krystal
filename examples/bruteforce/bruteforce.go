
package main

import (
	"bytes"
	"fmt"
	"log"
	"math"
	"math/big"
	"time"

	"krystal"
)

const (
	nodeCount      = 10
	edgesPerNode   = krystal.DefaultEdgeCount
	pathLength     = 4
	passwordTrials = 10
)

func main() {
	graph, err := krystal.NewRandomGraph(nodeCount, edgesPerNode)
	if err != nil {
		log.Fatal(err)
	}

	key, err := graph.GenerateKey(pathLength)
	if err != nil {
		log.Fatal(err)
	}

	plaintext := []byte("Krystal security benchmark")
	ciphertext, err := graph.Encrypt(key, plaintext)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("KRYSTAL SECURITY BENCHMARK")
	fmt.Println("--------------------------")

	benchmarkBruteForce(graph, key, ciphertext, plaintext)
	benchmarkArgon2id(graph, key, plaintext)
}

func benchmarkBruteForce(
	graph *krystal.Graph,
	target *krystal.Key,
	ciphertext, plaintext []byte,
) {
	keyspace := new(big.Int).Mul(
		big.NewInt(nodeCount),
		new(big.Int).Exp(
			big.NewInt(edgesPerNode),
			big.NewInt(pathLength),
			nil,
		),
	)

	fmt.Println("\n[Graph brute-force]")
	fmt.Printf("Keyspace: %s paths (%.2f bits)\n",
		keyspace.String(),
		math.Log2(float64(keyspace.Int64())),
	)

	var attempts uint64
	var recovered *krystal.Key
	path := make([]int, pathLength)

	start := time.Now()

	for node := 0; node < nodeCount && recovered == nil; node++ {
		search(graph, node, 0, path, ciphertext, plaintext,
			&attempts, &recovered)
	}

	elapsed := time.Since(start)
	if recovered == nil {
		log.Fatal("Brute-force failed")
	}

	rate := float64(attempts) / elapsed.Seconds()

	fmt.Printf("Result: %v\n", bytes.Equal(plaintext, mustDecrypt(graph, recovered, ciphertext)))
	fmt.Printf("Attempts: %d | Time: %s | Rate: %.0f attempts/sec\n",
		attempts, elapsed, rate)
	fmt.Printf("Original key:  %d %v\n", target.StartNodeID, target.Path)
	fmt.Printf("Recovered key: %d %v\n", recovered.StartNodeID, recovered.Path)

	largeKeyspace := new(big.Float).SetInt(
		new(big.Int).Mul(
			big.NewInt(50),
			new(big.Int).Exp(big.NewInt(6), big.NewInt(16), nil),
		),
	)

	total, _ := largeKeyspace.Float64()
	years := total / rate / (60 * 60 * 24 * 365.25)

	fmt.Printf("50 nodes / 16 steps: %.2e paths | %.2f years (full search)\n",
		total, years)
}

func search(
	graph *krystal.Graph,
	node, depth int,
	path []int,
	ciphertext, plaintext []byte,
	attempts *uint64,
	recovered **krystal.Key,
) bool {
	if depth == len(path) {
		*attempts++

		candidate := &krystal.Key{
			StartNodeID: node,
			Path:        append([]int(nil), path...),
		}

		decrypted, err := graph.Decrypt(candidate, ciphertext)
		if err == nil && bytes.Equal(decrypted, plaintext) {
			*recovered = candidate
			return true
		}
		return false
	}

	for edge := 0; edge < edgesPerNode; edge++ {
		path[depth] = edge
		if search(graph, node, depth+1, path, ciphertext,
			plaintext, attempts, recovered) {
			return true
		}
	}

	return false
}

func benchmarkArgon2id(
	graph *krystal.Graph,
	key *krystal.Key,
	plaintext []byte,
) {
	fmt.Println("\n[Argon2id]")

	password := "correct-horse-battery-staple"

	ciphertext, err := graph.EncryptWithPassword(key, password, plaintext)
	if err != nil {
		log.Fatal(err)
	}

	decrypted, err := graph.DecryptWithPassword(key, password, ciphertext)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		log.Fatal("Correct password verification failed")
	}

	start := time.Now()

	for i := 0; i < passwordTrials; i++ {
		_, err := graph.DecryptWithPassword(
			key, "incorrect-password", ciphertext,
		)
		if err == nil {
			log.Fatal("Incorrect password accepted")
		}
	}

	elapsed := time.Since(start)

	fmt.Printf("Correct password: verified\n")
	fmt.Printf("Incorrect attempts: %d | Time: %s | Rate: %.2f attempts/sec\n",
		passwordTrials, elapsed,
		float64(passwordTrials)/elapsed.Seconds())
}

func mustDecrypt(
	graph *krystal.Graph,
	key *krystal.Key,
	ciphertext []byte,
) []byte {
	plaintext, err := graph.Decrypt(key, ciphertext)
	if err != nil {
		log.Fatal(err)
	}
	return plaintext
}
