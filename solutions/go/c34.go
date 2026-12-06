// Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.
//
// The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
// so the "shared secret" is zero and the attacker can derive the same key.
package main

import (
	"encoding/hex"
	"math/big"
)

const message34 = "Ice ice baby, too cold"

func solve34() (string, M) {
	rng := newRng(34)
	p, g := nistP, nistG
	alice, bob := &Party{rng: rng}, &Party{rng: rng}
	var log []M
	note := func(from, to, what, note string) {
		log = append(log, M{"from": from, "to": to, "what": what, "note": note})
	}

	// A -> M -> B: the attacker swaps A for p.
	bigA := alice.keygen(p, g)
	note("A", "M", "p, g, A", "real_public")
	note("M", "B", "p, g, p", "replaced")
	bigB := bob.keygen(p, g)
	bob.finish(p)
	// B -> M -> A: the attacker swaps B for p.
	note("B", "M", "B", "real_public")
	note("M", "A", "p", "replaced")
	alice.finish(p)

	// Both sides now hold s = 0; the attacker knows that without knowing a or b.
	zero := new(big.Int)
	packetA := seal(rng, alice.s, []byte(message34))
	note("A", "B", "AES-CBC(msg) + iv", "relayed")
	seenA := string(openSealed(zero, packetA))
	packetB := seal(rng, bob.s, openSealed(bob.s, packetA))
	note("B", "A", "AES-CBC(msg) + iv", "relayed")
	seenB := string(openSealed(zero, packetB))

	return seenA, M{
		"log":              log,
		"public_differ":    bigA.Cmp(bigB) != 0,
		"s_alice":          alice.s,
		"s_bob":            bob.s,
		"packet_a":         hex.EncodeToString(packetA),
		"packet_b":         hex.EncodeToString(packetB),
		"attacker_reads_a": seenA,
		"attacker_reads_b": seenB,
		"echo_received":    string(openSealed(alice.s, packetB)),
	}
}
