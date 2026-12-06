// DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43.
package main

import (
	"encoding/hex"
	"math/big"
)

var (
	dsaP = parseBig(""+
		"800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76"+
		"c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232"+
		"c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1", 16)
	dsaQ = parseBig("f4f47f05794b256174bba6e9b396a7707e563c5b", 16)
	dsaG = parseBig(""+
		"5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389"+
		"b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88"+
		"7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291", 16)
)

func dsaDigest(message []byte) *big.Int { return fromBytes(sha1(message)) }

// dsaSign signs the hash h with private key x and nonce k. strict=false skips the r != 0 check.
func dsaSign(x, h, k, g *big.Int, strict bool) (r, s *big.Int) {
	r = modpow(g, k, dsaP)
	r.Mod(r, dsaQ)
	s = mulmod(invmod(k, dsaQ), add(h, mul(x, r)), dsaQ)
	if strict && (r.Sign() == 0 || s.Sign() == 0) {
		panic("unusable nonce")
	}
	return r, s
}

// dsaVerify checks a signature; strict=false models an implementation that forgets to check 0 < r < q.
func dsaVerify(y, h, r, s, g *big.Int, strict bool) bool {
	inRange := func(v *big.Int) bool { return v.Sign() > 0 && v.Cmp(dsaQ) < 0 }
	if strict && !(inRange(r) && inRange(s)) {
		return false
	}
	w := invmod(s, dsaQ)
	v := mulmod(modpow(g, mulmod(h, w, dsaQ), dsaP), modpow(y, mulmod(r, w, dsaQ), dsaP), dsaP)
	return v.Mod(v, dsaQ).Cmp(r) == 0
}

// keyFromNonce is x = (s*k - h) / r mod q: knowing one nonce gives away the private key.
func keyFromNonce(h, r, s, k *big.Int) *big.Int {
	return mulmod(sub(mul(s, k), h), invmod(r, dsaQ), dsaQ)
}

// fingerprint is the SHA-1 of the key written as lowercase hex text, as the challenge defines it.
func fingerprint(x *big.Int) string {
	return hex.EncodeToString(sha1([]byte(hexnum(x))))
}
