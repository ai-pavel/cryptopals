// Challenge 40 — Implement an E=3 RSA Broadcast attack.
//
// The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
// The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
package main

import "math/big"

const message40 = "The same secret sent to three friends"

func solve40() (string, M) {
	rng := newRng(40)
	m := fromBytes([]byte(message40))
	var ns, cs []*big.Int // all the attacker sees
	var captured []M
	bigN := big.NewInt(1)
	for range 3 {
		n := rsaKeygen(rng, 256).n
		c := modpow(m, three, n)
		ns, cs = append(ns, n), append(cs, c)
		captured = append(captured, M{"n": hexnum(n), "c": hexnum(c)})
		bigN.Mul(bigN, n)
	}

	// CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
	var terms []string
	total := new(big.Int)
	for i, n := range ns {
		ms := new(big.Int).Quo(bigN, n)
		term := new(big.Int).Mul(cs[i], ms)
		term.Mul(term, invmod(ms, n))
		total.Add(total, term)
		terms = append(terms, hexnum(term.Mod(term, bigN)))
	}
	cube := total.Mod(total, bigN) // equals m^3 exactly, because m^3 < n0 * n1 * n2
	root := icbrt(cube)

	text := string(toBytes(root))
	return text, M{
		"captured": captured,
		"terms":    terms,
		"cube":     hexnum(cube),
		"root":     hexnum(root),
		"exact":    new(big.Int).Exp(root, three, nil).Cmp(cube) == 0,
		"message":  text,
	}
}
