// Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.
//
// The point addition formulas never use the curve's b. If Alice does not check that the point she
// receives is on her curve, we can send points from other curves (same a, different b) that have
// small-order subgroups, learn her secret modulo each small order, and combine the residues.
package main

import (
	"bytes"
	"math/big"
	"slices"
)

// Curves that differ from ours only in b, with the number of points on each (given in the statement).
var weakCurves59 = []struct {
	b     int64
	order *big.Int
}{
	{210, parseBig("233970423115425145550826547352470124412", 10)},
	{504, parseBig("233970423115425145544350131142039591210", 10)},
	{727, parseBig("233970423115425145545378039958152057148", 10)},
}

// macPoint is HMAC-SHA256 keyed by the point written as the text "x,y" in decimal, or "O" for infinity.
func macPoint(point *Point, message []byte) []byte {
	key := "O"
	if point != nil {
		key = point.x.String() + "," + point.y.String()
	}
	return hmacSHA256([]byte(key), message)
}

func solve59() (string, M) {
	rng := newRng(59)
	scalar := func() *big.Int { return add(one, randBelow(rng, sub(ecN, one))) }

	// A normal handshake works: both sides derive the same point.
	aSecret, bSecret := scalar(), scalar()
	handshakeOK := ecEqual(ecMul(aSecret, ecMul(bSecret, ecG)), ecMul(bSecret, ecMul(aSecret, ecG)))

	// Alice answers any point with a MAC keyed by secret * point; she never validates the point.
	secret, queries := scalar(), 0
	alice := func(point *Point) []byte {
		queries++
		return macPoint(ecMul(secret, point), subgroupMessage)
	}

	var residues, moduli []int
	var steps []M
	product := big.NewInt(1)
	for _, curve := range weakCurves59 {
		b := big.NewInt(curve.b)
		for _, r := range smallFactors(curve.order) {
			if r == 2 || slices.Contains(moduli, r) || product.Cmp(ecN) > 0 {
				continue
			}
			cofactor := floorDiv(curve.order, big.NewInt(int64(r)))
			var h *Point
			for h == nil { // a point of order r on the weak curve
				h = ecMul(cofactor, randomPoint(rng, b))
			}
			tag := alice(h)
			var k *Point
			residue := 0
			for !bytes.Equal(macPoint(k, subgroupMessage), tag) { // k runs through 0*h, 1*h, 2*h, ...
				k = ecAdd(k, h)
				residue++
			}
			residues = append(residues, residue)
			moduli = append(moduli, r)
			product.Mul(product, big.NewInt(int64(r)))
			steps = append(steps, M{"b": curve.b, "r": r, "x": hexnum(h.x), "on_real_curve": onCurve(h, ecB),
				"on_weak_curve": onCurve(h, b), "residue": residue})
		}
	}

	x, modulus := crt(bigs(residues), bigs(moduli))
	return hexnum(x), M{
		"base_order_is_n": ecMul(ecN, ecG) == nil,
		"handshake_ok":    handshakeOK,
		"real_b":          ecB.Int64(),
		"steps":           steps,
		"queries":         queries,
		"modulus_bits":    modulus.BitLen(),
		"n_bits":          ecN.BitLen(),
		"secret":          hexnum(x),
		"correct":         x.Cmp(secret) == 0,
	}
}
