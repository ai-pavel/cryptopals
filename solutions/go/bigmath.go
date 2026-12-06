// Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"math/big"
)

var (
	// nistP is the 1536-bit MODP group from RFC 3526, as given in challenge 33.
	nistP, _ = new(big.Int).SetString(""+
		"ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd"+
		"ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed"+
		"ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f"+
		"83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff", 16)
	nistG = big.NewInt(2)

	one, two, three = big.NewInt(1), big.NewInt(2), big.NewInt(3)
	smallPrimes     = []int64{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}
)

// toBytes is the minimal big-endian encoding; zero is the empty string.
func toBytes(n *big.Int) []byte { return n.Bytes() }

func fromBytes(data []byte) *big.Int { return new(big.Int).SetBytes(data) }

// hexnum formats a number the way it travels through the trace: lowercase hex without a prefix.
func hexnum(n *big.Int) string { return n.Text(16) }

// parseBig reads a number literal in the given base.
func parseBig(s string, base int) *big.Int {
	n, ok := new(big.Int).SetString(s, base)
	if !ok {
		panic("bad number: " + s)
	}
	return n
}

// add, sub and mul return a fresh number, so formulas read left to right and nothing is aliased.
func add(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
func sub(a, b *big.Int) *big.Int { return new(big.Int).Sub(a, b) }
func mul(a, b *big.Int) *big.Int { return new(big.Int).Mul(a, b) }

// mulmod is a*b mod m, never negative for a positive m.
func mulmod(a, b, m *big.Int) *big.Int {
	x := mul(a, b)
	return x.Mod(x, m)
}

// modpow is base^exp mod m.
func modpow(base, exp, m *big.Int) *big.Int { return new(big.Int).Exp(base, exp, m) }

// randBelow is a reproducible "random" number in [0, n): enough bytes from the generator, reduced mod n.
func randBelow(rng *Rng, n *big.Int) *big.Int {
	x := fromBytes(rng.bytes((n.BitLen() + 7) / 8))
	return x.Mod(x, n)
}

func sha256Sum(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func hmacSHA256(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

// egcd is extended Euclid: it returns (g, x, y) with a*x + b*y = g = gcd(a, b).
func egcd(a, b *big.Int) (g, x, y *big.Int) {
	a, b = new(big.Int).Set(a), new(big.Int).Set(b)
	x0, y0, x1, y1 := big.NewInt(1), big.NewInt(0), big.NewInt(0), big.NewInt(1)
	t := new(big.Int)
	for b.Sign() != 0 {
		q := new(big.Int).Quo(a, b)
		a, b = b, a.Sub(a, t.Mul(q, b))
		x0, x1 = x1, x0.Sub(x0, t.Mul(q, x1))
		y0, y1 = y1, y0.Sub(y0, t.Mul(q, y1))
	}
	return a, x0, y0
}

// invmod is the multiplicative inverse of a modulo m; it panics if there is none.
func invmod(a, m *big.Int) *big.Int {
	g, x, _ := egcd(new(big.Int).Mod(a, m), m)
	if g.Cmp(one) != 0 {
		panic("no inverse")
	}
	return x.Mod(x, m)
}

// isProbablePrime is Miller–Rabin with twelve fixed bases, so every language agrees on the answer.
func isProbablePrime(n *big.Int) bool {
	if n.Cmp(two) < 0 {
		return false
	}
	for _, p := range smallPrimes {
		if new(big.Int).Mod(n, big.NewInt(p)).Sign() == 0 {
			return n.IsInt64() && n.Int64() == p
		}
	}
	last := new(big.Int).Sub(n, one) // n - 1 = d * 2^r with d odd
	d, r := new(big.Int).Set(last), 0
	for d.Bit(0) == 0 {
		d.Rsh(d, 1)
		r++
	}
bases:
	for _, a := range smallPrimes {
		x := modpow(big.NewInt(a), d, n)
		if x.Cmp(one) == 0 || x.Cmp(last) == 0 {
			continue
		}
		for i := 1; i < r; i++ {
			if x.Mul(x, x).Mod(x, n).Cmp(last) == 0 {
				continue bases
			}
		}
		return false
	}
	return true
}

// genPrime finds a prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1.
func genPrime(rng *Rng, bits int) *big.Int {
	n := fromBytes(rng.bytes(bits / 8))
	n.SetBit(n, bits-1, 1).SetBit(n, 0, 1)
	for new(big.Int).Mod(n, three).Cmp(two) != 0 || !isProbablePrime(n) {
		n.Add(n, two)
	}
	return n
}

// RSAKey is a key pair together with the primes it was built from.
type RSAKey struct{ p, q, n, e, d *big.Int }

// rsaKeygen makes an RSA key with e = 3 from two primes of `bits` bits each.
func rsaKeygen(rng *Rng, bits int) RSAKey {
	p, q := genPrime(rng, bits), genPrime(rng, bits)
	et := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
	return RSAKey{p, q, new(big.Int).Mul(p, q), three, invmod(three, et)}
}

// icbrt is the integer cube root (floor) by binary search.
func icbrt(n *big.Int) *big.Int {
	lo, hi := new(big.Int), new(big.Int).Lsh(one, uint((n.BitLen()+2)/3+1))
	for lo.Cmp(hi) < 0 {
		mid := new(big.Int).Add(lo, hi)
		mid.Add(mid, one).Rsh(mid, 1)
		if new(big.Int).Exp(mid, three, nil).Cmp(n) <= 0 {
			lo = mid
		} else {
			hi = mid.Sub(mid, one)
		}
	}
	return lo
}

// rsaDecrypt is c^d mod n computed through the two prime factors (CRT), about four times faster.
func rsaDecrypt(key RSAKey, c *big.Int) *big.Int {
	half := func(p *big.Int) *big.Int {
		return modpow(new(big.Int).Mod(c, p), new(big.Int).Mod(key.d, sub(p, one)), p)
	}
	mp, mq := half(key.p), half(key.q)
	h := mulmod(sub(mp, mq), invmod(key.q, key.p), key.p)
	return h.Mul(h, key.q).Add(h, mq).Mod(h, key.n)
}

// floorDiv rounds the quotient towards minus infinity, like Python's a // b. The divisor must be
// positive: there big.Int.Div (Euclidean) floors, while Quo would truncate towards zero.
func floorDiv(a, b *big.Int) *big.Int { return new(big.Int).Div(a, b) }

// ceilDiv rounds the quotient towards plus infinity: -(-a // b). The divisor must be positive.
func ceilDiv(a, b *big.Int) *big.Int {
	q := new(big.Int).Neg(a)
	return q.Neg(q.Div(q, b))
}
