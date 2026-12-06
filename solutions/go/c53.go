// Challenge 53 — Kelsey and Schneier's Expandable Messages.
//
// A long message passes through many intermediate hash states. Hitting any one of them is far
// easier than hitting the final hash. The length in the padding would give the trick away, so we
// first build an "expandable message": a prefix that can be made any length without changing its hash.
package main

import (
	"bytes"
	"fmt"
)

const bits53, init53, k53 = 16, 0x5EED, 8

// Pair53 is one link of the expandable message: a single block, or `Extra` dummy blocks
// plus one block, both leading to the same state.
type Pair53 struct {
	Extra    int `json:"extra"`
	Short    int `json:"short"`
	LongLast int `json:"long_last"`
	State    int `json:"state"`
	Tries    int `json:"tries"`
}

func solve53() (string, M) {
	mdCalls = 0
	original := newRng(53).bytes(16 << k53) // 2^K blocks
	target := mdHash(original, init53, bits53)

	// 1. Expandable message: K pairs (one block) vs (2^i dummy blocks + one block), same output state.
	var pairs []Pair53
	h := init53
	dummy := mdBlock(0)
	for i := k53 - 1; i >= 0; i-- {
		longStart := mdAbsorb(h, bytes.Repeat(dummy, 1<<i), bits53)
		a, b, next, tries := collide(h, longStart, bits53)
		pairs = append(pairs, Pair53{1 << i, a, b, next, tries})
		h = next
	}

	// 2. Every intermediate state of the original, by the number of blocks consumed.
	where, s := map[int]int{}, init53
	for i := 0; i < 1<<k53; i++ {
		s = mdCompress(s, original[16*i:16*i+16], bits53)
		if _, seen := where[s]; !seen && i+1 > k53 { // the prefix needs at least K blocks plus the bridge
			where[s] = i + 1
		}
	}

	// 3. A bridge block from the expandable message's end into one of those states.
	t := 0
	for where[mdCompress(h, mdBlock(t), bits53)] == 0 {
		t++
	}
	index := where[mdCompress(h, mdBlock(t), bits53)]

	// 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
	extra := index - 1 - k53
	var prefix []byte
	var chosen []bool
	for _, p := range pairs {
		takeLong := extra&p.Extra != 0
		chosen = append(chosen, takeLong)
		if takeLong {
			prefix = append(append(prefix, bytes.Repeat(dummy, p.Extra)...), mdBlock(p.LongLast)...)
		} else {
			prefix = append(prefix, mdBlock(p.Short)...)
		}
	}
	forged := append(append(bytes.Clone(prefix), mdBlock(t)...), original[16*index:]...)

	forgedHash := mdHash(forged, init53, bits53)
	return fmt.Sprintf("%04x", forgedHash), M{
		"bits": bits53, "blocks": 1 << k53,
		"pairs":         pairs,
		"bridge":        M{"block": t, "tries": t + 1, "index": index},
		"chosen":        chosen,
		"prefix_blocks": len(prefix) / 16,
		"target":        target, "forged_hash": forgedHash,
		"same_length":      len(forged) == len(original),
		"differ":           !bytes.Equal(forged, original),
		"match":            forgedHash == target,
		"calls":            mdCalls,
		"brute_force_cost": 1 << bits53,
	}
}
