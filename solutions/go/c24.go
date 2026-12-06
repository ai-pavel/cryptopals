// Challenge 24 — Create the MT19937 stream cipher and break it.
//
// The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
// enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
package main

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strconv"
)

const (
	known24 = "AAAAAAAAAAAAAA"
	start24 = 1_700_000_000 // virtual clock, as in challenge 22
)

// timeSeedOf24 answers: is this token just MT19937 seeded with a timestamp from the last hour?
// Returns the seed, or -1.
func timeSeedOf24(token []byte, now int) int {
	for t := now; t > now-3600; t-- {
		if bytes.Equal(mtKeystream(uint32(t), len(token)), token) {
			return t
		}
	}
	return -1
}

func solve24() (string, M) {
	rng := newRng(24)
	seed := rng.randint(0, 0xFFFF)
	prefix := rng.bytes(rng.randint(4, 20))
	ct := mtCrypt(uint32(seed), slices.Concat(prefix, []byte(known24)))

	// Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
	tailAt := len(ct) - len(known24)
	want := xorRepeat(ct[tailAt:], []byte(known24)) // the keystream those bytes must have had
	found := -1
	for guess := 0; guess < 0x10000 && found < 0; guess++ {
		if bytes.Equal(mtKeystream(uint32(guess), len(ct))[tailAt:], want) {
			found = guess
		}
	}
	plaintext := mtCrypt(uint32(found), ct)

	// Part 2: is this password-reset token just MT19937 seeded with a recent timestamp?
	issued := start24 + rng.randint(0, 600)
	now := issued + rng.randint(1, 600)
	weakToken := mtKeystream(uint32(issued), 16)
	strongToken := rng.bytes(16) // stands in for a token from a real random source

	return strconv.Itoa(found), M{
		"ciphertext":  hex.EncodeToString(ct),
		"prefix_len":  len(prefix),
		"known":       known24,
		"seed":        found,
		"seeds_tried": found + 1,
		"correct":     found == seed,
		"plaintext":   hex.EncodeToString(plaintext),
		"tokens": []M{
			{"token": hex.EncodeToString(weakToken), "seed": timeSeedOf24(weakToken, now), "now": now},
			{"token": hex.EncodeToString(strongToken), "seed": timeSeedOf24(strongToken, now), "now": now},
		},
	}
}
