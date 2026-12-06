// Challenge 39 — Implement RSA.
//
// Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
// decryption are a single modular exponentiation each.
package main

import "math/big"

const message39 = "RSA is just modular exponentiation"

// egcdSteps lists the rows of extended Euclid, for the visualization.
func egcdSteps(a, b int) []M {
	var rows []M
	x0, x1 := 1, 0
	for b != 0 {
		q := a / b
		rows = append(rows, M{"a": a, "b": b, "q": q, "x": x0})
		a, b = b, a-q*b
		x0, x1 = x1, x0-q*x1
	}
	return append(rows, M{"a": a, "b": 0, "q": 0, "x": x0})
}

func solve39() (string, M) {
	// A toy key from a prime table, small enough to follow by hand.
	p, q, e, m := big.NewInt(71), big.NewInt(89), three, big.NewInt(42)
	n, et := big.NewInt(71*89), big.NewInt(70*88)
	d := invmod(e, et)
	c := modpow(m, e, n)
	small := M{"p": p, "q": q, "n": n, "et": et, "e": e, "d": d, "m": m, "c": c, "back": modpow(c, d, n)}

	// A real-sized key: two 256-bit primes.
	key := rsaKeygen(newRng(39), 256)
	m = fromBytes([]byte(message39))
	c = modpow(m, key.e, key.n)
	back := string(toBytes(modpow(c, key.d, key.n)))

	return back, M{
		"invmod_check": M{"a": 17, "m": 3120, "result": invmod(big.NewInt(17), big.NewInt(3120)), "expected": 2753},
		"egcd":         egcdSteps(17, 3120),
		"small":        small,
		"big": M{"p": hexnum(key.p), "q": hexnum(key.q), "n": hexnum(key.n), "e": 3,
			"d": hexnum(key.d), "m": hexnum(m), "c": hexnum(c)},
		"decrypted": back,
	}
}
