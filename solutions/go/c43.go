// Challenge 43 — DSA key recovery from nonce.
//
// The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
// k until g^k mod p mod q equals r, then solve the signing equation for the private key.
package main

import "math/big"

const (
	message43 = "For those that envy a MC it can be hazardous to your health\n" +
		"So be friendly, a matter of life and death, just like a etch-a-sketch\n"
	expectedFingerprint43 = "0954edd5e0afe5542a4adf012611a91912a3ec16"
)

var (
	y43 = parseBig(""+
		"84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc"+
		"d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb"+
		"095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17", 16)
	r43 = parseBig("548099063082341131477253921760299949438196259240", 10)
	s43 = parseBig("857042759984254168557880549501802188789837994940", 10)
)

func solve43() (string, M) {
	// Our own DSA works: sign and verify with a fresh key.
	rng := newRng(43)
	xOwn := add(one, randBelow(rng, sub(dsaQ, one)))
	kOwn := add(one, randBelow(rng, sub(dsaQ, one)))
	hOwn := dsaDigest([]byte("hello, DSA"))
	rOwn, sOwn := dsaSign(xOwn, hOwn, kOwn, dsaG, true)
	yOwn := modpow(dsaG, xOwn, dsaP)
	own := M{"r": hexnum(rOwn), "s": hexnum(sOwn),
		"valid":                dsaVerify(yOwn, hOwn, rOwn, sOwn, dsaG, true),
		"tampered_valid":       dsaVerify(yOwn, add(hOwn, one), rOwn, sOwn, dsaG, true),
		"key_from_known_nonce": keyFromNonce(hOwn, rOwn, sOwn, kOwn).Cmp(xOwn) == 0}

	// The attack: walk through g^k for k = 1, 2, ... (one multiplication per step).
	h := dsaDigest([]byte(message43))
	found, gk := -1, big.NewInt(1)
	for k := 1; k < 1<<16; k++ {
		gk = mulmod(gk, dsaG, dsaP)
		if new(big.Int).Mod(gk, dsaQ).Cmp(r43) == 0 {
			found = k
			break
		}
	}
	k := big.NewInt(int64(found))
	x := keyFromNonce(h, r43, s43, k)
	r, s := dsaSign(x, h, k, dsaG, true)

	return fingerprint(x), M{
		"digest":             hexnum(h),
		"own":                own,
		"k":                  found,
		"x":                  hexnum(x),
		"public_key_matches": modpow(dsaG, x, dsaP).Cmp(y43) == 0,
		"resigned_matches":   r.Cmp(r43) == 0 && s.Cmp(s43) == 0,
		"fingerprint":        fingerprint(x),
		"fingerprint_ok":     fingerprint(x) == expectedFingerprint43,
	}
}
