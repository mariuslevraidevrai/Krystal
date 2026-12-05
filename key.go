package krystal

import(
	"errors"
)

// GenerateKey builds a random path of a given length across the graph.
func (g *Graph) GenerateKey(steps int) (*key, error) {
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

	key := &key{
		StartNodeID: currentID,
		Path:        make([]string, 0, steps),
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

		var chosenLabel string
		var chosenEdge Edge
		edgeIdx := 0
		for label, edge := range node.Edges {
			if edgeIdx == targetIdx {
				chosenLabel = label
				chosenEdge = edge
				break
			}
			edgeIdx++
		}

		key.Path = append(key.Path, chosenLabel)
		currentID = chosenEdge.TargetID
	}

	return key, nil
}