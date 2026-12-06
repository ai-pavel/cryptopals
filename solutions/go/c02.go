// Challenge 2 — Fixed XOR.
package main

import "encoding/hex"

const (
	a02 = "1c0111001f010100061a024b53535009181c"
	b02 = "686974207468652062756c6c277320657965"
)

func solve02() (string, M) {
	a, b := unhex(a02), unhex(b02)
	out := make([]byte, min(len(a), len(b)))
	for i := range out {
		out[i] = a[i] ^ b[i]
	}
	res := hex.EncodeToString(out)
	return res, M{"a": a02, "b": b02, "out": res}
}
