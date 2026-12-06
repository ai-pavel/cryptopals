// Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.
//
// The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
// "public key" of small order r, his answer depends only on his secret modulo r, which we can find
// by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
package main

var (
	p57 = parseBig("7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592910475480089726140708102474957429903531369589969318716771", 10)
	g57 = parseBig("4565356397095740655436854503483826832136106141639563487732438195343690437606117828318042418238184896212352329118608100083187535033402010599512641674644143", 10)
	q57 = parseBig("236234353446506858198510045061214171961", 10)
)

func solve57() (string, M) {
	rng := newRng(57)
	bob := newBob(rng, p57, g57, q57)
	factors := smallFactors(floorDiv(sub(p57, one), q57))
	x, modulus, steps := confine(rng, bob, p57, factors, q57)
	macChecks := 0
	for _, step := range steps {
		macChecks += step["tries"].(int)
	}
	return hexnum(x), M{
		"q_bits":       q57.BitLen(),
		"factors":      factors,
		"steps":        steps,
		"modulus_bits": modulus.BitLen(),
		"queries":      bob.queries,
		"mac_checks":   macChecks,
		"secret":       hexnum(x),
		"correct":      x.Cmp(bob.secret) == 0,
	}
}
