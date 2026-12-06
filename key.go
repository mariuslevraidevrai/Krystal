package krystal

import (
	"errors"
)

// GenerateKey builds a random path of a given length across the graph using integer edge indices.
func (g *Graph) GenerateKey(steps int) (*Key, error) {
	if len(g.Nodes) == 0 || steps < 1 {
		return nil, errors.New("empty graph or invalid step count")
	}

	startID, err := cryptoRandInt(len(g.Nodes))
	if err != nil {
		return nil, err
	}

	var currentID int
	idx := 0
	for id := range g.Nodes {
		if idx == startID {
			currentID = id
			break
		}
		idx++
	}

	key := &Key{
		StartNodeID: currentID,
		Path:        make([]int, 0, steps),
	}

	for i := 0; i < steps; i++ {
		node := g.Nodes[currentID]
		if len(node.Edges) == 0 {
			return nil, errors.New("dead end reached: node has no outgoing edges")
		}

		targetIdx, err := cryptoRandInt(len(node.Edges))
		if err != nil {
			return nil, err
		}

		var chosenIdx int
		var chosenEdge Edge
		edgeCount := 0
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