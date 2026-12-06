package main

import (
	"fmt"
	"krystal"
)

func main() {
	masterSeed := []byte("my-secret-seed")
	
	graph, err := krystal.NewDeterministicGraph(masterSeed, 50, 6)
	if err != nil {
		panic(err)
	}

	fmt.Printf("Determinist graph init successfully ! Total nodes : %d\n", len(graph.Nodes))
}