// Challenge 21 — Implement the MT19937 Mersenne Twister RNG.
package main

import "strconv"

const (
	seed21       = 5489       // the reference implementation's default seed
	knownFirst21 = 3499211612 // its well-known first output
)

func solve21() (string, M) {
	gen := newMT(seed21)
	var steps []M
	var first uint32
	for i := range 10 {
		raw := gen.raw()
		stages := temperStages(raw)
		if i == 0 {
			first = stages[3]
		}
		steps = append(steps, M{"index": i, "raw": raw, "stages": stages})
	}
	return strconv.FormatUint(uint64(first), 10), M{
		"seed":        seed21,
		"state_head":  newMT(seed21).mt[:6], // state right after seeding, before the first twist
		"steps":       steps,
		"known_first": knownFirst21,
		"matches":     first == knownFirst21,
	}
}
