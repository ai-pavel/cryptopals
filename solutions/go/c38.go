// Challenge 38 — Offline dictionary attack on simplified SRP.
//
// Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
// b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
package main

import (
	"bytes"
	"encoding/hex"
	"math/big"
)

func solve38() (string, M) {
	rng := newRng(38)
	n, g := nistP, nistG
	words := readLines("data/38.txt")
	password := words[rng.randint(0, len(words)-1)] // the victim's secret

	// The client talks to what it believes is the server.
	a := randBelow(rng, n)
	bigA := modpow(g, a, n)
	// The attacker answers with values of its own choosing.
	salt := rng.bytes(16)
	b := randBelow(rng, n)
	bigB := modpow(g, b, n)
	u := fromBytes(rng.bytes(16))
	// The client computes its proof from the password.
	x := hashInt(salt, []byte(password))
	sClient := modpow(bigB, x.Mul(u, x).Add(x, a), n) // exponent a + u*x
	proof := hmacSHA256(sha256Sum(dec(sClient)), salt)

	// Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
	var steps []M
	found := ""
	for _, word := range words {
		xu := hashInt(salt, []byte(word))
		xu.Mul(xu, u)
		s := modpow(new(big.Int).Mul(bigA, modpow(g, xu, n)), b, n)
		hit := bytes.Equal(hmacSHA256(sha256Sum(dec(s)), salt), proof)
		steps = append(steps, M{"word": word, "match": hit})
		if hit {
			found = word
			break
		}
	}

	return found, M{
		"dictionary_size": len(words),
		"A":               hexnum(bigA),
		"B":               hexnum(bigB),
		"u":               hexnum(u),
		"salt":            hex.EncodeToString(salt),
		"proof":           hex.EncodeToString(proof),
		"steps":           steps,
		"password":        found,
		"correct":         found == password,
	}
}
