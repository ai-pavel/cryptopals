// Challenge 54 — Kelsey and Kohno's Nostradamus Attack.
//
// Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
// funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
// final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
package main

import (
	"fmt"
	"slices"
)

const (
	bits54, init54, k54 = 16, 0x5EED, 5
	messageBlocks54     = 4
	result54            = "Final score: Boston 5, New York 3. I knew it all along."
)

// Node54 is a funnel node: a state and the block that leads from it to the next level.
type Node54 struct {
	State int `json:"state"`
	Block int `json:"block"`
}

func solve54() (string, M) {
	mdCalls = 0
	rng := newRng(54)

	// 1. Before the event: 2^K distinct leaf states, collided pairwise level by level.
	var leaves []int
	for len(leaves) < 1<<k54 {
		if s := rng.randint(0, 1<<bits54-1); !slices.Contains(leaves, s) {
			leaves = append(leaves, s)
		}
	}
	var levels [][]Node54
	states := leaves
	for len(states) > 1 {
		var nodes []Node54
		var next []int
		for j := 0; j < len(states); j += 2 {
			a, b, out, _ := collide(states[j], states[j+1], bits54)
			nodes = append(nodes, Node54{states[j], a}, Node54{states[j+1], b})
			next = append(next, out)
		}
		levels = append(levels, nodes)
		states = next
	}
	root := states[0]
	totalLen := 16 * (messageBlocks54 + 1 + k54) // message + glue block + K blocks down the funnel
	commitment := mdFinish(root, totalLen, bits54)
	buildCalls := mdCalls

	// 2. After the event: write the real result, then find a glue block into any leaf.
	message := fmt.Appendf(nil, "%-*s", 16*messageBlocks54, result54)
	h := mdAbsorb(init54, message, bits54)
	t := 0
	for !slices.Contains(leaves, mdCompress(h, mdBlock(t), bits54)) {
		t++
	}
	leaf := slices.Index(leaves, mdCompress(h, mdBlock(t), bits54))

	// 3. Follow the funnel from that leaf to the root.
	forged := append(slices.Clone(message), mdBlock(t)...)
	var path []int
	pos := leaf
	for _, nodes := range levels {
		forged = append(forged, mdBlock(nodes[pos].Block)...)
		path = append(path, pos)
		pos /= 2
	}

	final := mdHash(forged, init54, bits54)
	return fmt.Sprintf("%04x", commitment), M{
		"bits": bits54, "k": k54,
		"levels":             levels,
		"root":               root,
		"commitment":         commitment,
		"build_calls":        buildCalls,
		"message":            string(message),
		"glue":               M{"block": t, "tries": t + 1, "leaf": leaf},
		"path":               path,
		"forged_blocks":      len(forged) / 16,
		"final":              final,
		"match":              final == commitment && len(forged) == totalLen,
		"expected_glue_cost": 1 << (bits54 - k54),
	}
}
