// Challenge 23 — Clone an MT19937 RNG from its output.
//
// Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
// and from then on our copy produces the same numbers as the original.
package main

import "fmt"

const predict23 = 1000

func solve23() (string, M) {
	victim := newMT(newRng(23).u32())
	outputs := make([]uint32, mtN)
	state := make([]uint32, mtN)
	for i := range outputs {
		outputs[i] = victim.next()
		state[i] = untemper(outputs[i])
	}

	clone := mtFromState(state)
	hits := 0
	var sample []M
	for i := range predict23 {
		real, ours := victim.next(), clone.next()
		if real == ours {
			hits++
		}
		if i < 8 {
			sample = append(sample, M{"real": real, "predicted": ours})
		}
	}

	var steps []M
	for i, y := range outputs[:8] {
		steps = append(steps, M{"index": i, "out": y, "stages": untemperStages(y)})
	}
	return fmt.Sprintf("%d/%d", hits, predict23), M{
		"observed": mtN,
		"steps":    steps,
		"sample":   sample,
		"hits":     hits,
		"predict":  predict23,
	}
}
