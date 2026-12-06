// Challenge 58 — Pollard's Method for Catching Kangaroos.
//
// When a discrete logarithm is known to lie in an interval, it can be found in about the square
// root of the interval's size. Combined with the residues from small-subgroup confinement, this
// recovers a secret even when the small subgroups reveal only part of it.
package main

import "math/big"

var (
	p58 = parseBig("11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369848233294239851519212341844337347119899874391456329785623", 10)
	q58 = parseBig("335062023296420808191071248367701059461", 10)
	g58 = parseBig("622952335333961296978159266084741085889881358738459939978290179936063635566740258555167783009058567397963466103140082647486611657350811560630587013183357", 10)
	// The two sample targets from the statement, by the bit length of the interval.
	samples58 = []struct {
		bits int
		y    *big.Int
	}{
		{20, parseBig("7760073848032689505395005705677365876654629189298052775754597607446617558600394076764814236081991643094239886772481052254010323780165093955236429914607119", 10)},
		{40, parseBig("9388897478013399550694114614498790691034187453089355259602614074132918843899833277397448144245883225611726912025846772975325932794909655215329941809013733", 10)},
	}
)

func solve58() (string, M) {
	var samples []M
	for _, sample := range samples58 {
		run := kangaroo(p58, g58, sample.y, new(big.Int), new(big.Int).Lsh(one, uint(sample.bits)))
		samples = append(samples, M{
			"index": run.index.Int64(), "k": run.k, "tame_steps": run.tameSteps, "wild_steps": run.wildSteps,
			"range_bits": sample.bits, "correct": modpow(g58, run.index, p58).Cmp(sample.y) == 0,
		})
	}

	// Bob again: the small subgroups give only x mod r this time.
	rng := newRng(58)
	bob := newBob(rng, p58, g58, q58)
	n, r, steps := confine(rng, bob, p58, smallFactors(floorDiv(sub(p58, one), q58)), q58)
	// x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
	yShifted := mulmod(bob.public, modpow(g58, sub(q58, n), p58), p58)
	top := floorDiv(sub(q58, one), r)
	run := kangaroo(p58, modpow(g58, r, p58), yShifted, new(big.Int), top)
	x := add(n, mul(run.index, r))

	return hexnum(x), M{
		"samples":    samples,
		"steps":      steps,
		"known_bits": r.BitLen(),
		"q_bits":     q58.BitLen(),
		"residue":    hexnum(n),
		"range_bits": top.BitLen(),
		"kangaroo": M{"k": run.k, "tame_steps": run.tameSteps, "wild_steps": run.wildSteps,
			"m": hexnum(run.index)},
		"secret":  hexnum(x),
		"correct": x.Cmp(bob.secret) == 0,
	}
}
