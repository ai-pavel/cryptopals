// Challenge 45 — DSA parameter tampering.
//
// If an attacker may choose the generator g, signatures stop meaning anything:
// g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
// g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
package main

import (
	"fmt"
	"math/big"
)

var messages45 = []string{"Hello, world", "Goodbye, world"}

func solve45() (string, M) {
	rng := newRng(45)
	x := add(one, randBelow(rng, sub(dsaQ, one)))
	k := add(one, randBelow(rng, sub(dsaQ, one)))

	// accepts verifies one signature against every message and counts the successes.
	forged := 0
	accepts := func(y, r, s, g *big.Int, strict bool) []bool {
		var out []bool
		for _, m := range messages45 {
			out = append(out, dsaVerify(y, dsaDigest([]byte(m)), r, s, g, strict))
		}
		return out
	}
	count := func(flags []bool) []bool {
		for _, ok := range flags {
			if ok {
				forged++
			}
		}
		return flags
	}

	// g = 0: the public key and every r collapse to 0.
	g0 := new(big.Int)
	y0 := modpow(g0, x, dsaP)
	r0, s0 := dsaSign(x, dsaDigest([]byte(messages45[0])), k, g0, false)
	zero := M{"y": hexnum(y0), "r": hexnum(r0), "s": hexnum(s0),
		"accepts":        count(accepts(y0, r0, s0, g0, false)),
		"strict_accepts": accepts(y0, r0, s0, g0, true)}

	// g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
	g1 := add(dsaP, one)
	y1 := modpow(g1, x, dsaP)
	z := add(one, randBelow(rng, sub(dsaQ, one)))
	r1 := modpow(y1, z, dsaP)
	r1.Mod(r1, dsaQ)
	s1 := mulmod(r1, invmod(z, dsaQ), dsaQ)
	one45 := M{"y": hexnum(y1), "z": hexnum(z), "r": hexnum(r1), "s": hexnum(s1),
		"accepts": count(accepts(y1, r1, s1, g1, true))}

	return fmt.Sprintf("%d/4", forged), M{"messages": messages45, "g_zero": zero, "g_p_plus_1": one45}
}
