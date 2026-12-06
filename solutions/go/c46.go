// Challenge 46 — RSA parity oracle.
//
// The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
// ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/big"
)

const (
	secret46    = "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ=="
	keepEvery46 = 8 // the trace keeps every 8th of the 1024 steps
)

func solve46() (string, M) {
	secret, err := base64.StdEncoding.DecodeString(secret46)
	check(err)
	key := rsaKeygen(newRng(46), 512)
	n, e := key.n, key.e

	isEven := func(c *big.Int) bool { return rsaDecrypt(key, c).Bit(0) == 0 }

	c := modpow(fromBytes(secret), e, n)
	double := modpow(two, e, n)

	// The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
	lo, hi, bits := new(big.Int), big.NewInt(1), n.BitLen()
	upper := func(i int) []byte { return toBytes(new(big.Int).Rsh(mul(n, hi), uint(i))) }
	var steps []M
	for i := 1; i <= bits; i++ {
		c = mulmod(c, double, n)
		even := isEven(c)
		lo.Lsh(lo, 1)
		hi.Lsh(hi, 1)
		if even {
			hi.Sub(hi, one) // no wrap: the plaintext is in the lower half
		} else {
			lo.Add(lo, one) // wrapped past n: the upper half
		}
		if i%keepEvery46 == 0 || i == bits {
			steps = append(steps, M{"i": i, "even": even, "upper": hex.EncodeToString(upper(i))})
		}
	}

	recovered := upper(bits)
	return string(recovered), M{
		"bits":       bits,
		"queries":    bits,
		"keep_every": keepEvery46,
		"steps":      steps,
		"recovered":  string(recovered),
		"correct":    bytes.Equal(recovered, secret),
	}
}
