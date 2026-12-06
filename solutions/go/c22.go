// Challenge 22 — Crack an MT19937 seed.
//
// A generator seeded with the current time has only as many possible seeds as there were seconds
// recently. We replay the clock backwards until the first output matches.
// The waiting is simulated with a virtual clock, so the run is instant and reproducible.
package main

import "strconv"

const start22 = 1_700_000_000 // virtual "now" at the beginning, Unix seconds

// routine22 waits, seeds with the timestamp, waits again.
// Returns the first output, the time now and the secret seed.
func routine22(rng *Rng) (output uint32, now, seed int) {
	seed = start22 + rng.randint(40, 1000)
	now = seed + rng.randint(40, 1000)
	return newMT(uint32(seed)).next(), now, seed
}

func solve22() (string, M) {
	output, now, trueSeed := routine22(newRng(22))

	tried, found := 0, -1
	var recent []M
	for t := now; t > now-3600 && found < 0; t-- {
		value := newMT(uint32(t)).next()
		tried++
		recent = append(recent, M{"t": t, "out": value, "match": value == output})
		if value == output {
			found = t
		}
	}

	return strconv.Itoa(found), M{
		"output":  output,
		"now":     now,
		"tried":   tried,
		"steps":   recent[max(len(recent)-12, 0):], // the last candidates before the hit
		"seed":    found,
		"correct": found == trueSeed,
	}
}
