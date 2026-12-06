package krystal

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

// Direction constants representing integer edge indices for fast lookup.
const (
	North = iota
	South
	East
	West
	Up
	Down
)

// DefaultEdgeCount defines the standard number of outgoing edges per node.
const DefaultEdgeCount = 6

// Edge represents a directed transition to another node with its own salt/weight.
type Edge struct {
	TargetID int
	Weight   []byte
}

// Node represents an immutable vertex in the graph containing cryptographic entropy.
type Node struct {
	ID    int
	Value []byte
	Edges map[int]Edge // Integer keys for zero-overhead hash lookups
}

// Graph represents the shared, immutable topological universe.
type Graph struct {
	Nodes map[int]*Node
}

// KrystalKey contains the starting point and the sequence of integer edge indices to follow.
type Key struct {
	StartNodeID int
	Path        []int
}

// NewDefaultRandomGraph generates a random graph using the default 6 directional indices.
func NewDefaultRandomGraph(nodeCount int) (*Graph, error) {
	return NewRandomGraph(nodeCount, DefaultEdgeCount)
}

// NewRandomGraph generates a dense random graph with cryptographic entropy and integer edges.
func NewRandomGraph(nodeCount int, edgesPerNode int) (*Graph, error) {
	if nodeCount < 2 || edgesPerNode < 1 {
		return nil, errors.New("graph requires at least 2 nodes and 1 edge per node")
	}

	g := &Graph{
		Nodes: make(map[int]*Node, nodeCount),
	}

	for i := 0; i < nodeCount; i++ {
		val := make([]byte, 32)
		if _, err := rand.Read(val); err != nil {
			return nil, err
		}
		g.Nodes[i] = &Node{
			ID:    i,
			Value: val,
			Edges: make(map[int]Edge, edgesPerNode),
		}
	}

	for i := 0; i < nodeCount; i++ {
		for edgeIdx := 0; edgeIdx < edgesPerNode; edgeIdx++ {
			target, err := cryptoRandInt(nodeCount)
			if err != nil {
				return nil, err
			}
			weight := make([]byte, 16)
			if _, err := rand.Read(weight); err != nil {
				return nil, err
			}
			g.Nodes[i].Edges[edgeIdx] = Edge{
				TargetID: target,
				Weight:   weight,
			}
		}
	}

	return g, nil
}

// DeriveSecret traverses the graph using integer indices and pre-allocated memory
// to derive a 32-byte key via HKDF-SHA256.
func (g *Graph) DeriveSecret(key *Key) ([]byte, int, error) {
	return g.DeriveSecretWithPassword(key, "", nil)
}

// DeriveSecretWithPassword traverses the graph using integer indices and combines it with an Argon2id-secured password
// using a provided salt to derive a robust 32-byte key via HKDF-SHA256.
func (g *Graph) DeriveSecretWithPassword(key *Key, password string, pwdSalt []byte) ([]byte, int, error) {
	if key == nil || len(key.Path) == 0 {
		return nil, -1, errors.New("invalid key or empty path")
	}

	currentNode, exists := g.Nodes[key.StartNodeID]
	if !exists {
		return nil, -1, fmt.Errorf("starting node %d not found", key.StartNodeID)
	}

	// Pre-allocate exact buffer size: 32 (start node) + steps * (4 bytes int + 16 bytes weight + 32 bytes target) + optional 32 bytes password hash
	estimatedSize := 32 + len(key.Path)*(4+16+32)
	if password != "" {
		estimatedSize += 32
	}

	ikmBuffer := make([]byte, 0, estimatedSize)
	ikmBuffer = append(ikmBuffer, currentNode.Value...)

	var stepBytes [4]byte
	for step, edgeIdx := range key.Path {
		edge, ok := currentNode.Edges[edgeIdx]
		if !ok {
			return nil, -1, fmt.Errorf("edge %d does not exist at node %d (step %d)", edgeIdx, currentNode.ID, step)
		}

		nextNode, exists := g.Nodes[edge.TargetID]
		if !exists {
			return nil, -1, fmt.Errorf("target node %d not found", edge.TargetID)
		}

		binary.BigEndian.PutUint32(stepBytes[:], uint32(edgeIdx))
		ikmBuffer = append(ikmBuffer, stepBytes[:]...)
		ikmBuffer = append(ikmBuffer, edge.Weight...)
		ikmBuffer = append(ikmBuffer, nextNode.Value...)

		currentNode = nextNode
	}

	// Secure password hashing and stretching using Argon2id with the provided salt
	if password != "" {
		if len(pwdSalt) < 16 {
			return nil, -1, errors.New("argon2id salt must be at least 16 bytes")
		}

		pwdHash := argon2.IDKey(
			[]byte(password),
			pwdSalt,
			1,
			64*1024,
			4,
			32,
		)

		ikmBuffer = append(ikmBuffer, pwdHash...)
	}

	salt := []byte("krystal-graph-fast-kdf-salt-v2")
	info := []byte("krystal-symmetric-encryption-key")

	hkdfReader := hkdf.New(sha256.New, ikmBuffer, salt, info)
	derivedKey := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, derivedKey); err != nil {
		return nil, -1, fmt.Errorf("failed to derive key via hkdf: %w", err)
	}

	return derivedKey, currentNode.ID, nil
}

// NewDeterministicGraph generates a deterministic graph using a master seed.
// Anyone with the same master seed will generate the exact same topological map.
func NewDeterministicGraph(masterSeed []byte, nodeCount int, edgesPerNode int) (*Graph, error) {
	if len(masterSeed) == 0 {
		return nil, errors.New("master seed cannot be empty")
	}
	if nodeCount < 2 || edgesPerNode < 1 {
		return nil, errors.New("graph requires at least 2 nodes and 1 edge per node")
	}

	// Use HKDF-SHA256 to deterministically expand the master seed into a pseudorandom byte stream
	salt := []byte("krystal-deterministic-graph-salt-v1")
	info := []byte("krystal-graph-expansion-context")
	
	totalBytesNeeded := nodeCount*32 + nodeCount*edgesPerNode*(4+16)
	
	hkdfReader := hkdf.New(sha256.New, masterSeed, salt, info)
	streamBuffer := make([]byte, totalBytesNeeded)
	if _, err := io.ReadFull(hkdfReader, streamBuffer); err != nil {
		return nil, fmt.Errorf("failed to expand master seed: %w", err)
	}

	cursor := 0
	g := &Graph{
		Nodes: make(map[int]*Node, nodeCount),
	}

	for i := 0; i < nodeCount; i++ {
		val := make([]byte, 32)
		copy(val, streamBuffer[cursor:cursor+32])
		cursor += 32

		g.Nodes[i] = &Node{
			ID:    i,
			Value: val,
			Edges: make(map[int]Edge, edgesPerNode),
		}
	}

	for i := 0; i < nodeCount; i++ {
		for edgeIdx := 0; edgeIdx < edgesPerNode; edgeIdx++ {
			targetBytes := streamBuffer[cursor : cursor+4]
			cursor += 4
			targetID := int(binary.BigEndian.Uint32(targetBytes)) % nodeCount

			weight := make([]byte, 16)
			copy(weight, streamBuffer[cursor:cursor+16])
			cursor += 16

			g.Nodes[i].Edges[edgeIdx] = Edge{
				TargetID: targetID,
				Weight:   weight,
			}
		}
	}

	return g, nil
}

func cryptoRandInt(max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

// ToDot generates a Graphviz DOT representation of the graph using integer edge indices.
func (g *Graph) ToDot() string {
	dot := "digraph KrystalGraph {\n"
	dot += "  node [shape=circle, style=filled, fillcolor=lightblue];\n"
	
	for _, node := range g.Nodes {
		for edgeIdx, edge := range node.Edges {
			dot += fmt.Sprintf("  %d -> %d [label=\"Edge %d\"];\n", node.ID, edge.TargetID, edgeIdx)
		}
	}
	dot += "}\n"
	return dot
}