// Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.
//
// A point is a pair (x, y); the point at infinity (the group identity) is nil.
package main

import "math/big"

var (
	ecP     = parseBig("233970423115425145524320034830162017933", 10)
	ecA     = big.NewInt(-95051)
	ecB     = big.NewInt(11279326)
	ecG     = &Point{big.NewInt(182), parseBig("85518893674295321206118380980485522083", 10)}
	ecN     = parseBig("29246302889428143187362802287225875743", 10)  // the prime order of G
	ecOrder = parseBig("233970423115425145498902418297807005944", 10) // points on the whole curve: 8 * N
)

// Point is an affine point with coordinates in [0, p); points are never modified in place.
type Point struct{ x, y *big.Int }

func ecEqual(p1, p2 *Point) bool {
	if p1 == nil || p2 == nil {
		return p1 == p2
	}
	return p1.x.Cmp(p2.x) == 0 && p1.y.Cmp(p2.y) == 0
}

// ecAdd is point addition. Note that the curve's b never appears: the formulas work on any curve with this a.
func ecAdd(p1, p2 *Point) *Point {
	if p1 == nil {
		return p2
	}
	if p2 == nil {
		return p1
	}
	var m *big.Int
	switch {
	case p1.x.Cmp(p2.x) == 0 && new(big.Int).Mod(add(p1.y, p2.y), ecP).Sign() == 0:
		return nil
	case ecEqual(p1, p2):
		m = mulmod(add(mul(three, mul(p1.x, p1.x)), ecA), invmod(mul(two, p1.y), ecP), ecP)
	default:
		m = mulmod(sub(p2.y, p1.y), invmod(sub(p2.x, p1.x), ecP), ecP)
	}
	x3 := sub(sub(mul(m, m), p1.x), p2.x)
	x3.Mod(x3, ecP)
	y3 := sub(mul(m, sub(p1.x, x3)), p1.y)
	return &Point{x3, y3.Mod(y3, ecP)}
}

// ecMul is scalar multiplication by double-and-add.
func ecMul(k *big.Int, point *Point) *Point {
	var result *Point
	for i := 0; i < k.BitLen(); i++ {
		if k.Bit(i) == 1 {
			result = ecAdd(result, point)
		}
		point = ecAdd(point, point)
	}
	return result
}

// curveRHS is x^3 + a*x + b, not reduced.
func curveRHS(x, b *big.Int) *big.Int {
	return add(add(mul(mul(x, x), x), mul(ecA, x)), b)
}

// onCurve tells whether the point lies on the curve with the given b.
func onCurve(point *Point, b *big.Int) bool {
	if point == nil {
		return true
	}
	d := sub(mul(point.y, point.y), curveRHS(point.x, b))
	return d.Mod(d, ecP).Sign() == 0
}

// sqrtMod is a square root of n modulo the prime p by Tonelli–Shanks, or nil if n is not a square.
func sqrtMod(n, p *big.Int) *big.Int {
	n = new(big.Int).Mod(n, p)
	if n.Sign() == 0 {
		return n
	}
	last := sub(p, one)
	half := new(big.Int).Rsh(last, 1)
	if modpow(n, half, p).Cmp(one) != 0 {
		return nil
	}
	q, s := new(big.Int).Set(last), 0
	for q.Bit(0) == 0 {
		q.Rsh(q, 1)
		s++
	}
	z := big.NewInt(2)
	for modpow(z, half, p).Cmp(last) != 0 { // the smallest non-residue
		z.Add(z, one)
	}
	m, c, t := s, modpow(z, q, p), modpow(n, q, p)
	r := modpow(n, q.Add(q, one).Rsh(q, 1), p)
	for t.Cmp(one) != 0 {
		i := 0
		for t2 := t; t2.Cmp(one) != 0; t2 = mulmod(t2, t2, p) {
			i++
		}
		b := modpow(c, new(big.Int).Lsh(one, uint(m-i-1)), p)
		m, c = i, mulmod(b, b, p)
		t, r = mulmod(t, c, p), mulmod(r, b, p)
	}
	return r
}

// randomPoint is a pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a square.
func randomPoint(rng *Rng, b *big.Int) *Point {
	for {
		x := randBelow(rng, ecP)
		if y := sqrtMod(curveRHS(x, b), ecP); y != nil && y.Sign() != 0 {
			return &Point{x, y}
		}
	}
}
