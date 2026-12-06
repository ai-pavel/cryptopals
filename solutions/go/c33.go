// Challenge 33 — Implement Diffie-Hellman.
//
// Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
// value to your own secret gives the same number on both sides.
package main

import (
	"encoding/hex"
	"math/big"
)

func exchange33(rng *Rng, p, g *big.Int) map[string]*big.Int {
	a, b := randBelow(rng, p), randBelow(rng, p)
	bigA, bigB := modpow(g, a, p), modpow(g, b, p)
	return map[string]*big.Int{"p": p, "g": g, "a": a, "b": b, "A": bigA, "B": bigB,
		"s_alice": modpow(bigB, a, p), "s_bob": modpow(bigA, b, p)}
}

func solve33() (string, M) {
	rng := newRng(33)
	small := exchange33(rng, big.NewInt(37), big.NewInt(5)) // small enough to stay JSON numbers
	large := exchange33(rng, nistP, nistG)
	key := hex.EncodeToString(sha1(toBytes(large["s_alice"]))[:16]) // 128 bits of key material from the shared secret
	largeHex := M{}
	for k, v := range large {
		largeHex[k] = hexnum(v)
	}
	return key, M{
		"small": small,
		"big":   largeHex,
		"match": small["s_alice"].Cmp(small["s_bob"]) == 0 && large["s_alice"].Cmp(large["s_bob"]) == 0,
		"key":   key,
	}
}
