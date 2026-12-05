package krystal

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"io"
	
	"golang.org/x/crypto/hkdf"
)

// DefaultLabels provides a standard set of directional edge labels.
var DefaultLabels = []string{"NORTH", "SOUTH", "EAST", "WEST", "UP", "DOWN"}

// Edge represents a directed transition to another node with its own salt/weight.
type Edge struct {
	TargetID int
	Weight   []byte
}

// Node represents a vertex in the graph containing cryptographic entropy.
type Node struct {
	ID    int
	Value []byte
	Edges map[string]Edge
}

// Graph represents the shared topological universe with thread-safety protection.
type Graph struct {
	Nodes map[int]*Node
	mu    sync.RWMutex
}

// KrystalKey contains the starting point and the sequence of edges to follow.
type key struct {
	StartNodeID int
	Path        []string
}

// NewDefaultRandomGraph generates a random graph using the DefaultLabels.
func NewDefaultRandomGraph(nodeCount int) (*Graph, error) {
	return NewRandomGraph(nodeCount, DefaultLabels)
}

// NewRandomGraph generates a dense random graph with cryptographic entropy.
func NewRandomGraph(nodeCount int, labels []string) (*Graph, error) {
	if nodeCount < 2 || len(labels) == 0 {
		return nil, errors.New("graph requires at least 2 nodes and 1 label")
	}

	g := &Graph{
		Nodes: make(map[int]*Node),
	}

	for i := 0; i < nodeCount; i++ {
		val := make([]byte, 32)
		if _, err := rand.Read(val); err != nil {
			return nil, err
		}
		g.Nodes[i] = &Node{
			ID:    i,
			Value: val,
			Edges: make(map[string]Edge),
		}
	}

	for i := 0; i < nodeCount; i++ {
		for _, label := range labels {
			target, err := cryptoRandInt(nodeCount)
			if err != nil {
				return nil, err
			}
			weight := make([]byte, 16)
			if _, err := rand.Read(weight); err != nil {
				return nil, err
			}
     		g.Nodes[i].Edges[label] = Edge{
				TargetID: target,
				Weight:   weight,
			}
		}
	}

	return g, nil
}

// DeriveSecret traverses the graph according to the key and uses HKDF-SHA256
// to securely derive a 32-byte cryptographic key, returning the final destination node ID.
func (g *Graph) DeriveSecret(key *key) ([]byte, int, error) {
	if key == nil || len(key.Path) == 0 {
		return nil, -1, errors.New("invalid key or empty path")
	}

	g.mu.RLock()
	currentNode, exists := g.Nodes[key.StartNodeID]
	g.mu.RUnlock()

	if !exists {
		return nil, -1, fmt.Errorf("starting node %d not found", key.StartNodeID)
	}

	var ikmBuffer []byte
	ikmBuffer = append(ikmBuffer, currentNode.Value...)

	for step, label := range key.Path {
		g.mu.RLock()
		edge, ok := currentNode.Edges[label]
		g.mu.RUnlock()

		if !ok {
			return nil, -1, fmt.Errorf("edge '%s' does not exist at node %d (step %d)", label, currentNode.ID, step)
		}

		g.mu.RLock()
		nextNode, exists := g.Nodes[edge.TargetID]
		g.mu.RUnlock()

		if !exists {
			return nil, -1, fmt.Errorf("target node %d not found", edge.TargetID)
		}

		ikmBuffer = append(ikmBuffer, []byte(label)...)
		ikmBuffer = append(ikmBuffer, edge.Weight...)
		ikmBuffer = append(ikmBuffer, nextNode.Value...)

		currentNode = nextNode
	}

	salt := []byte("krystal-graph-kdf-salt-v1")
	info := []byte("krystal-symmetric-encryption-key")

	hkdfReader := hkdf.New(sha256.New, ikmBuffer, salt, info)
	derivedKey := make([]byte, 32) // Clé de 32 octets pour XChaCha20-Poly1305
	if _, err := io.ReadFull(hkdfReader, derivedKey); err != nil {
		return nil, -1, fmt.Errorf("failed to derive key via hkdf: %w", err)
	}

	return derivedKey, currentNode.ID, nil
}

// DeriveSecretWithPassword traverses the graph according to the key and combines it with a password
// to derive a robust 32-byte cryptographic key via HKDF-SHA256.
func (g *Graph) DeriveSecretWithPassword(key *key, password string) ([]byte, int, error) {
	if key == nil || len(key.Path) == 0 {
		return nil, -1, errors.New("invalid key or empty path")
	}

	g.mu.RLock()
	currentNode, exists := g.Nodes[key.StartNodeID]
	g.mu.RUnlock()

	if !exists {
		return nil, -1, fmt.Errorf("starting node %d not found", key.StartNodeID)
	}

	// Collect path entropy (base IKM)
	var ikmBuffer []byte
	ikmBuffer = append(ikmBuffer, currentNode.Value...)

	for step, label := range key.Path {
		g.mu.RLock()
		edge, ok := currentNode.Edges[label]
		g.mu.RUnlock()

		if !ok {
			return nil, -1, fmt.Errorf("edge '%s' does not exist at node %d (step %d)", label, currentNode.ID, step)
		}

		g.mu.RLock()
		nextNode, exists := g.Nodes[edge.TargetID]
		g.mu.RUnlock()

		if !exists {
			return nil, -1, fmt.Errorf("target node %d not found", edge.TargetID)
		}

		ikmBuffer = append(ikmBuffer, []byte(label)...)
		ikmBuffer = append(ikmBuffer, edge.Weight...)
		ikmBuffer = append(ikmBuffer, nextNode.Value...)

		currentNode = nextNode
	}

	// Securely integrate the password into the global entropy
	if password != "" {
		pwdHash := sha256.Sum256([]byte(password))
		ikmBuffer = append(ikmBuffer, pwdHash[:]...)
	}

	// Final derivation via HKDF-SHA256
	salt := []byte("krystal-graph-password-salt-v1")
	info := []byte("krystal-symmetric-encryption-password-key")

	hkdfReader := hkdf.New(sha256.New, ikmBuffer, salt, info)
	derivedKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, derivedKey); err != nil {
		return nil, -1, fmt.Errorf("failed to derive key via hkdf with password: %w", err)
	}

	return derivedKey, currentNode.ID, nil
}

func cryptoRandInt(max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

func (g *Graph) ToDot() string {
	g.mu.RLock()
	defer g.mu.RUnlock()

	dot := "digraph KrystalGraph {\n"
	dot += "  node [shape=circle, style=filled, fillcolor=lightblue];\n"
	
	for _, node := range g.Nodes {
		for label, edge := range node.Edges {
			dot += fmt.Sprintf("  %d -> %d [label=\"%s\"];\n", node.ID, edge.TargetID, label)
		}
	}
	dot += "}\n"
	return dot
}