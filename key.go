package krystal

import (
	"errors"
	"fmt"
)

// GenerateKey builds a random path of a given length across the graph using integer edge indices.
func (g *Graph) GenerateKey(steps int) (*Key, error) {
	nodeCount := len(g.Nodes)
	if nodeCount == 0 || steps < 1 {
		return nil, errors.New("empty graph or invalid step count")
	}

	startID, err := cryptoRandInt(nodeCount)
	if err != nil {
		return nil, err
	}

	if _, exists := g.Nodes[startID]; !exists {
		return nil, fmt.Errorf("starting node %d does not exist", startID)
	}

	key := &Key{
		StartNodeID: startID,
		Path:        make([]int, 0, steps),
	}

	currentID := startID
	for i := 0; i < steps; i++ {
		node := g.Nodes[currentID]
		if len(node.Edges) == 0 {
			return nil, errors.New("dead end reached: node has no outgoing edges")
		}

		targetIdx, err := cryptoRandInt(len(node.Edges))
		if err != nil {
			return nil, err
		}

		edgeCount := 0
		var chosenIdx int
		var chosenEdge Edge
		for edgeIdx, edge := range node.Edges {
			if edgeCount == targetIdx {
				chosenIdx = edgeIdx
				chosenEdge = edge
				break
			}
			edgeCount++
		}

		key.Path = append(key.Path, chosenIdx)
		currentID = chosenEdge.TargetID
	}

	return key, nil
}