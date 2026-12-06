// Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).
//
// A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
// anyone can construct a different public key under which someone else's signature verifies:
// in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
package main

import (
	"bytes"
	"fmt"
	"math/big"
	"slices"
)

const primeBits61 = 260

var (
	message61 = []byte("I, Alice, wrote this")
	factors61 = oddPrimes(2000) // the pool that the factors of p - 1 are drawn from
)

// oddPrimes lists the odd primes below limit (at most 2000) by trial division.
func oddPrimes(limit int) []int {
	var out []int
candidates:
	for n := 3; n < limit; n += 2 {
		for d := 3; d < 45 && d < n; d += 2 {
			if n%d == 0 {
				continue candidates
			}
		}
		out = append(out, n)
	}
	return out
}

func digest61(message []byte) *big.Int {
	h := fromBytes(sha256Sum(message))
	return h.Mod(h, ecN)
}

func ecdsaSign(message []byte, d, k *big.Int) (r, s *big.Int) {
	r = new(big.Int).Mod(ecMul(k, ecG).x, ecN)
	return r, mulmod(add(digest61(message), mul(d, r)), invmod(k, ecN), ecN)
}

func ecdsaVerify(message []byte, r, s *big.Int, public, base *Point) bool {
	w := invmod(s, ecN)
	point := ecAdd(ecMul(mulmod(digest61(message), w, ecN), base), ecMul(mulmod(r, w, ecN), public))
	return point != nil && new(big.Int).Mod(point.x, ecN).Cmp(r) == 0
}

// pad61 is the PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest (asn1SHA1 is in c42.go).
func pad61(message []byte, size int) *big.Int {
	tail := slices.Concat([]byte{0}, asn1SHA1, sha1(message))
	return fromBytes(slices.Concat([]byte{0, 1}, bytes.Repeat([]byte{0xff}, size-2-len(tail)), tail))
}

// smoothPrime finds a prime p = 2 * (product of distinct small primes) + 1 for which every number
// in `roots` is a primitive root. It returns (p, the small primes, candidates tried).
func smoothPrime(rng *Rng, banned []int, roots ...*big.Int) (p *big.Int, chosen []int, tries int) {
	for {
		tries++
		chosen = nil
		product := big.NewInt(2)
		for product.BitLen() < primeBits61 {
			f := factors61[rng.randint(0, len(factors61)-1)]
			if !slices.Contains(chosen, f) && !slices.Contains(banned, f) {
				chosen = append(chosen, f)
				product.Mul(product, big.NewInt(int64(f)))
			}
		}
		p = add(product, one)
		if isProbablePrime(p) && allPrimitive(roots, p, chosen) {
			slices.Sort(chosen)
			return p, chosen, tries
		}
	}
}

// allPrimitive tells whether every root generates the whole group modulo p, where p - 1 = 2 * product(factors).
func allPrimitive(roots []*big.Int, p *big.Int, factors []int) bool {
	for _, g := range roots {
		for _, f := range bigs(append([]int{2}, factors...)) {
			if modpow(g, floorDiv(sub(p, one), f), p).Cmp(one) == 0 {
				return false
			}
		}
	}
	return true
}

// dlogSmooth is Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time.
func dlogSmooth(g, y, p *big.Int, factors []int) *big.Int {
	var residues []int
	for _, f := range bigs(factors) {
		exp := floorDiv(sub(p, one), f)
		gf, yf := modpow(g, exp, p), modpow(y, exp, p) // both now live in the subgroup of order f
		e, cur := 0, big.NewInt(1)
		for cur.Cmp(yf) != 0 {
			cur = mulmod(cur, gf, p)
			e++
		}
		residues = append(residues, e)
	}
	x, _ := crt(bigs(residues), bigs(factors))
	return x
}

func hexPoint(point *Point) []string { return []string{hexnum(point.x), hexnum(point.y)} }

func solve61() (string, M) {
	rng := newRng(61)
	scalar := func() *big.Int { return add(one, randBelow(rng, sub(ecN, one))) }

	// --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
	d := scalar()
	qAlice := ecMul(d, ecG)
	r, s := ecdsaSign(message61, d, scalar())
	dEve := scalar()
	w := invmod(s, ecN)
	u1, u2 := mulmod(digest61(message61), w, ecN), mulmod(r, w, ecN)
	bigR := ecAdd(ecMul(u1, ecG), ecMul(u2, qAlice)) // the point the verifier reconstructs
	gEve := ecMul(invmod(add(u1, mul(u2, dEve)), ecN), bigR)
	qEve := ecMul(dEve, gEve)
	eveVerifiesEC := ecdsaVerify(message61, r, s, qEve, gEve)
	ecdsa := M{
		"r": hexnum(r), "s": hexnum(s),
		"alice_key":            hexPoint(qAlice),
		"eve_base":             hexPoint(gEve),
		"eve_key":              hexPoint(qEve),
		"alice_verifies":       ecdsaVerify(message61, r, s, qAlice, ecG),
		"eve_verifies":         eveVerifiesEC,
		"eve_base_has_order_n": ecMul(ecN, gEve) == nil,
		"keys_differ":          !ecEqual(qEve, qAlice),
	}

	// --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
	key := rsaKeygen(rng, 256)
	padded := pad61(message61, (key.n.BitLen()+7)/8)
	signature := modpow(padded, key.d, key.n)
	p, pFactors, pTries := smoothPrime(rng, nil, signature, padded)
	q, qFactors, qTries := smoothPrime(rng, pFactors, signature, padded)
	ep := dlogSmooth(signature, padded, p, append([]int{2}, pFactors...))
	eq := dlogSmooth(signature, padded, q, append([]int{2}, qFactors...))
	pOrder, qHalf := sub(p, one), new(big.Int).Rsh(q, 1) // p-1 and q-1 share only the factor 2
	eEve, _ := crt([]*big.Int{ep, eq.Mod(eq, qHalf)}, []*big.Int{pOrder, qHalf})
	nEve := mul(p, q)
	eveVerifiesRSA := modpow(signature, eEve, nEve).Cmp(padded) == 0
	dEveRSA := invmod(eEve, mul(pOrder, sub(q, one)))
	rsa := M{
		"alice_n":             hexnum(key.n),
		"signature":           hexnum(signature),
		"alice_verifies":      modpow(signature, key.e, key.n).Cmp(padded) == 0,
		"p":                   hexnum(p),
		"q":                   hexnum(q),
		"p_factors":           pFactors,
		"q_factors":           qFactors,
		"candidates_tried":    pTries + qTries,
		"eve_e":               hexnum(eEve),
		"eve_n":               hexnum(nEve),
		"eve_n_larger":        nEve.Cmp(key.n) > 0,
		"eve_verifies":        eveVerifiesRSA,
		"eve_has_private_key": modpow(modpow(padded, eEve, nEve), dEveRSA, nEve).Cmp(padded) == 0,
	}

	forged := 0
	for _, ok := range []bool{eveVerifiesEC, eveVerifiesRSA} {
		if ok {
			forged++
		}
	}
	return fmt.Sprintf("%d/2", forged), M{"message": string(message61), "ecdsa": ecdsa, "rsa": rsa}
}
