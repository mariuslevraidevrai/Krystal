package main

import (
	"fmt"
	"log"

	"krystal"
)

func main() {
	graph, err := krystal.NewDefaultRandomGraph(64)
	fmt.Println(graph.ToDot())
	if err != nil {
		log.Fatal(err)
	}

	key, err := graph.GenerateKey(8)
	if err != nil {
		log.Fatal(err)
	}

	_, endNodeID, _ := graph.DeriveSecret(key)
	fmt.Printf("Start: Node %d | Path: %v | Arrival: Node %d\n",
		key.StartNodeID, key.Path, endNodeID)

	msg := []byte("Confidential message protected by Krystal")
	encrypted, err := graph.Encrypt(key, msg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Encrypted (hex): %x\n", encrypted)

	decrypted, err := graph.Decrypt(key, encrypted)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Decrypted: %s\n", string(decrypted))
	graph.SaveToFile("graph.json")
}