// Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.
//
// Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.
package main

import (
	"bytes"
	"math/big"
	"math/bits"
)

var subgroupMessage = []byte("crazy flamboyant for the rap enjoyment")

// smallFactors lists the primes below 2^16 that divide n exactly once (repeated factors are skipped).
func smallFactors(n *big.Int) []int {
	var out []int
	n = new(big.Int).Set(n)
	d, q, r := new(big.Int), new(big.Int), new(big.Int)
	for i := 2; i < 1<<16; i++ {
		d.SetInt64(int64(i))
		count := 0
		for q.QuoRem(n, d, r); r.Sign() == 0; q.QuoRem(n, d, r) {
			n.Set(q)
			count++
		}
		if count == 1 {
			out = append(out, i)
		}
	}
	return out
}

// bigs converts small numbers to big ones.
func bigs(values []int) []*big.Int {
	out := make([]*big.Int, len(values))
	for i, v := range values {
		out[i] = big.NewInt(int64(v))
	}
	return out
}

// crt combines x = r_i (mod m_i) for pairwise coprime moduli into x mod (product of m_i).
func crt(residues, moduli []*big.Int) (x, m *big.Int) {
	x, m = new(big.Int), big.NewInt(1)
	for i, mod := range moduli {
		shift := mulmod(sub(residues[i], x), invmod(m, mod), mod)
		x.Add(x, shift.Mul(shift, m)) // shift x by a multiple of m to fix it mod `mod`
		m.Mul(m, mod)
	}
	return x.Mod(x, m), m
}

// macNum is HMAC-SHA256 keyed by the minimal big-endian bytes of a number.
func macNum(key *big.Int, message []byte) []byte { return hmacSHA256(toBytes(key), message) }

// Bob completes a key agreement with whatever public key he is given — he never checks its order.
type Bob struct {
	p, secret, public *big.Int
	queries           int
}

func newBob(rng *Rng, p, g, q *big.Int) *Bob {
	secret := randBelow(rng, q)
	return &Bob{p: p, secret: secret, public: modpow(g, secret, p)}
}

func (bob *Bob) respond(h *big.Int) (message, tag []byte) {
	bob.queries++
	return subgroupMessage, macNum(modpow(h, bob.secret, bob.p), subgroupMessage)
}

// confine learns Bob's secret modulo each small factor r, until the product of the factors exceeds
// `enough`. It returns (secret mod product, product, trace); if the factors run out first, the
// product is smaller.
func confine(rng *Rng, bob *Bob, p *big.Int, factors []int, enough *big.Int) (x, m *big.Int, steps []M) {
	var residues, moduli []int
	product, order := big.NewInt(1), sub(p, one)
	for _, r := range factors {
		if product.Cmp(enough) > 0 {
			break
		}
		cofactor := floorDiv(order, big.NewInt(int64(r)))
		h := big.NewInt(1)
		for h.Cmp(one) == 0 { // an element of order r
			h = modpow(add(one, randBelow(rng, order)), cofactor, p)
		}
		message, tag := bob.respond(h)
		k, residue := big.NewInt(1), 0
		for !bytes.Equal(macNum(k, message), tag) { // only r values are possible for h^x
			k = mulmod(k, h, p)
			residue++
		}
		residues = append(residues, residue)
		moduli = append(moduli, r)
		product.Mul(product, big.NewInt(int64(r)))
		steps = append(steps, M{"r": r, "residue": residue, "tries": residue + 1})
	}
	x, m = crt(bigs(residues), bigs(moduli))
	return x, m, steps
}

// isqrt is the integer square root (floor) by Newton's method.
func isqrt(n *big.Int) *big.Int {
	if n.Cmp(two) < 0 {
		return new(big.Int).Set(n)
	}
	x := new(big.Int).Lsh(one, uint((n.BitLen()+1)/2))
	for {
		y := floorDiv(n, x)
		if y.Add(y, x).Rsh(y, 1).Cmp(x) >= 0 {
			return x
		}
		x = y
	}
}

// modSmall is x mod k for a non-negative x and a small k, without allocating.
func modSmall(x *big.Int, k int) int {
	var rem uint
	words := x.Bits()
	for i := len(words) - 1; i >= 0; i-- {
		_, rem = bits.Div(rem, uint(words[i]), uint(k))
	}
	return int(rem)
}

// Catch is the result of a kangaroo hunt: the index found and what it cost.
type Catch struct {
	index                   *big.Int
	k, tameSteps, wildSteps int
}

// kangaroo finds the index of y to the base g, known to lie in [a, b], in about sqrt(b - a) steps.
//
// A tame kangaroo starts from g^b and sets a trap where it stops; a wild one starts from y.
// Both jump by 2^(position mod k), so once their paths meet they stay together.
func kangaroo(p, g, y, a, b *big.Int) Catch {
	width := sub(b, a)
	mean := new(big.Int).Rsh(isqrt(width), 1) // mean jump of about half the square root
	k := 1
	for big.NewInt((1<<k-1)/int64(k)).Cmp(mean) < 0 {
		k++
	}
	for ; ; k++ { // a new k changes the jumps if the wild one jumped past the trap
		sizes, jumps := make([]*big.Int, k), make([]*big.Int, k)
		for i := range jumps {
			sizes[i] = new(big.Int).Lsh(one, uint(i))
			jumps[i] = modpow(g, sizes[i], p)
		}
		// One jump in place: the scratch values are reused, so the loops below do not allocate.
		product, quotient := new(big.Int), new(big.Int)
		jump := func(distance, position *big.Int) {
			j := modSmall(position, k)
			distance.Add(distance, sizes[j])
			quotient.QuoRem(product.Mul(position, jumps[j]), p, position)
		}

		n := 4 * (1<<k - 1) / k // the tame kangaroo makes four times the mean jump size in steps
		xt, yt := new(big.Int), modpow(g, b, p)
		for i := 0; i < n; i++ {
			jump(xt, yt)
		}
		xw, yw, limit := new(big.Int), new(big.Int).Set(y), add(width, xt)
		for wild := 1; xw.Cmp(limit) < 0; wild++ {
			jump(xw, yw)
			if yw.Cmp(yt) == 0 {
				return Catch{sub(add(b, xt), xw), k, n, wild}
			}
		}
	}
}
