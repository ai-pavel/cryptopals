// Challenge 52 — Iterated Hash Function Multicollisions.
//
// In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
// each position can use either block of its pair. That makes concatenating two hashes far weaker
// than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
)

const (
	fBits52, gBits52 = 16, 20
	fInit52, gInit52 = 0x5EED, 0xC0FFE
)

func solve52() (string, M) {
	mdCalls = 0
	var pairs [][2]int
	var steps []M
	h := fInit52
	gStates := []int{gInit52} // g's state after every combination of the pairs so far
	found, pickA, pickB, gHash := false, 0, 0, 0
	fCalls, gCalls := 0, 0

	for !found {
		// One more collision in the cheap hash f doubles the pool of colliding messages.
		before := mdCalls
		a, b, next, tries := collide(h, h, fBits52)
		fCalls += mdCalls - before
		pairs = append(pairs, [2]int{a, b})
		steps = append(steps, M{"n": len(pairs), "state": h, "a": a, "b": b, "next": next, "tries": tries})
		h = next

		// Extend every message in the pool by either block and hash it with g.
		before = mdCalls
		extended := make([]int, 0, 2*len(gStates))
		for _, s := range gStates {
			extended = append(extended, mdCompress(s, mdBlock(a), gBits52), mdCompress(s, mdBlock(b), gBits52))
		}
		gStates = extended
		gCalls += mdCalls - before

		if len(pairs) >= gBits52/2 { // the pool is big enough for a birthday collision in g
			first := map[int]int{}
			for index, s := range gStates {
				if earlier, ok := first[s]; ok {
					found, pickA, pickB, gHash = true, earlier, index, s
					break
				}
				first[s] = index
			}
		}
	}

	n := len(pairs)
	// Message number index: bit k (from the top) picks block a or b of pair k.
	message := func(index int) []byte {
		var out []byte
		for k, pair := range pairs {
			out = append(out, mdBlock(pair[index>>(n-1-k)&1])...)
		}
		return out
	}
	messageA, messageB := message(pickA), message(pickB)

	return fmt.Sprintf("%04x%05x", h, gHash), M{
		"f_bits": fBits52, "g_bits": gBits52,
		"steps":   steps,
		"pool":    1 << n,
		"f_calls": fCalls, "g_calls": gCalls,
		"naive_cost": 1 << ((fBits52 + gBits52) / 2),
		"pick_a":     pickA, "pick_b": pickB,
		"message_a": hex.EncodeToString(messageA), "message_b": hex.EncodeToString(messageB),
		"f_hash": h, "g_hash": gHash,
		"differ": !bytes.Equal(messageA, messageB),
	}
}
