// Challenge 44 — DSA nonce recovery from repeated nonce.
//
// r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
// two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
package main

import (
	"math/big"
	"os"
	"strings"
)

const expectedFingerprint44 = "ca8f6f7c66fa362d40760d135b763eb8527d3d52"

var y44 = parseBig(""+
	"2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519"+
	"b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d"+
	"83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821", 16)

// Signature44 is one record of the file: the message, its signature and its hash m.
type Signature44 struct {
	msg     string
	s, r, m *big.Int
}

// readSignatures parses "name: value" lines; s and r are decimal, m is hex and closes a record.
func readSignatures(path string) []Signature44 {
	raw, err := os.ReadFile(path)
	check(err)
	var items []Signature44
	cur := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		name, value, _ := strings.Cut(line, ": ")
		cur[name] = value
		if name == "m" {
			items = append(items, Signature44{cur["msg"], parseBig(cur["s"], 10), parseBig(cur["r"], 10), parseBig(value, 16)})
			cur = map[string]string{}
		}
	}
	return items
}

func solve44() (string, M) {
	sigs := readSignatures("data/44.txt")

	// Group signatures by r; any group with two members shares a nonce.
	firstWithR := map[string]int{}
	var pairs [][2]int
	var listed []M
	for i, sig := range sigs {
		if first, ok := firstWithR[sig.r.String()]; ok {
			pairs = append(pairs, [2]int{first, i})
		} else {
			firstWithR[sig.r.String()] = i
		}
		listed = append(listed, M{"msg": sig.msg, "r": hexnum(sig.r), "s": hexnum(sig.s), "m": hexnum(sig.m)})
	}

	a, b := sigs[pairs[0][0]], sigs[pairs[0][1]]
	k := mulmod(sub(a.m, b.m), invmod(sub(a.s, b.s), dsaQ), dsaQ)
	x := keyFromNonce(a.m, a.r, a.s, k)

	return fingerprint(x), M{
		"signatures":         listed,
		"pairs":              pairs,
		"used":               pairs[0],
		"k":                  hexnum(k),
		"x":                  hexnum(x),
		"public_key_matches": modpow(dsaG, x, dsaP).Cmp(y44) == 0,
		"fingerprint":        fingerprint(x),
		"fingerprint_ok":     fingerprint(x) == expectedFingerprint44,
	}
}
