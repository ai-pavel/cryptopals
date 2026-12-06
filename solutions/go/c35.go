// Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.
//
// If the attacker controls g, the shared secret collapses to a value the attacker can name:
// g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
package main

import (
	"fmt"
	"math/big"
)

const message35 = "Ice ice baby, too cold"

func run35(rng *Rng, name string, g *big.Int) M {
	p := nistP
	alice, bob := &Party{rng: rng}, &Party{rng: rng}
	// The attacker rewrites g during the negotiation, so both sides accept the bad group.
	bigA, bigB := alice.keygen(p, g), bob.keygen(p, g)
	alice.finish(bigB)
	bob.finish(bigA)
	packet := seal(rng, alice.s, []byte(message35))

	// What the attacker deduces from g and the public values alone.
	guess, last := big.NewInt(1), new(big.Int).Sub(p, one)
	switch {
	case name == "p":
		guess = new(big.Int)
	case name == "p-1" && bigA.Cmp(last) == 0 && bigB.Cmp(last) == 0:
		guess = last // every power is 1 or p - 1; s = p - 1 only if both exponents are odd
	}

	return M{"g": name, "A": hexnum(bigA), "B": hexnum(bigB), "s_guess": hexnum(guess),
		"s_correct":      guess.Cmp(alice.s) == 0 && guess.Cmp(bob.s) == 0,
		"attacker_reads": string(openSealed(guess, packet))}
}

func solve35() (string, M) {
	rng := newRng(35)
	cases := []M{run35(rng, "1", one), run35(rng, "p", nistP), run35(rng, "p-1", new(big.Int).Sub(nistP, one))}
	broken := 0
	for _, c := range cases {
		if c["s_correct"] == true && c["attacker_reads"] == message35 {
			broken++
		}
	}
	return fmt.Sprintf("%d/%d", broken, len(cases)), M{"message": message35, "cases": cases}
}
