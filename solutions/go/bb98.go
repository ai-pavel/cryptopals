// Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48.
package main

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"math/big"
	"slices"
)

// pkcs1Pad builds 00 02 <non-zero random bytes> 00 <message>, `size` bytes in total.
func pkcs1Pad(rng *Rng, message []byte, size int) []byte {
	block := []byte{0, 2}
	for len(block) < size-1-len(message) {
		if b := rng.bytes(1)[0]; b != 0 {
			block = append(block, b)
		}
	}
	return append(append(block, 0), message...)
}

// PaddingOracle is the server's leak: does the decryption start with 00 02? It also counts the queries.
type PaddingOracle struct {
	key       RSAKey
	low, high *big.Int // 2B and 3B
	calls     int
}

func newPaddingOracle(key RSAKey) *PaddingOracle {
	shift := uint(8 * ((key.n.BitLen()+7)/8 - 2))
	return &PaddingOracle{key: key, low: new(big.Int).Lsh(two, shift), high: new(big.Int).Lsh(three, shift)}
}

func (o *PaddingOracle) conforming(c *big.Int) bool {
	o.calls++
	m := rsaDecrypt(o.key, c)
	return o.low.Cmp(m) <= 0 && m.Cmp(o.high) < 0
}

// interval is a closed range [lo, hi] that may still contain the plaintext.
type interval struct{ lo, hi *big.Int }

// bb98Attack returns the padded plaintext as a number and one trace entry per round.
func bb98Attack(n, e, c *big.Int, conforming func(*big.Int) bool) (*big.Int, []M) {
	size := (n.BitLen() + 7) / 8
	b := new(big.Int).Lsh(one, uint(8*(size-2)))
	b2, b3 := mul(two, b), mul(three, b)
	top := sub(b3, one) // 3B - 1
	intervals := []interval{{b2, top}}
	var steps []M
	var s *big.Int

	works := func(s *big.Int) bool { return conforming(mulmod(c, modpow(s, e, n), n)) }

	for i := 1; ; i++ {
		var phase string
		switch {
		case i == 1: // step 2a: the first multiplier, from n / 3B up
			phase, s = "2a", ceilDiv(n, b3)
			for !works(s) {
				s.Add(s, one)
			}
		case len(intervals) > 1: // step 2b: several intervals left, keep counting up
			phase = "2b"
			for s.Add(s, one); !works(s); {
				s.Add(s, one)
			}
		default: // step 2c: one interval, jump straight to good candidates
			phase = "2c"
			lo, hi := intervals[0].lo, intervals[0].hi
			r := ceilDiv(mul(two, sub(mul(hi, s), b2)), n)
		search:
			for ; ; r.Add(r, one) {
				rn := mul(r, n)
				last := floorDiv(add(top, rn), lo)
				for s = ceilDiv(add(b2, rn), hi); s.Cmp(last) <= 0; s.Add(s, one) {
					if works(s) {
						break search
					}
				}
			}
		}

		// Step 3: every interval is narrowed by what the new multiplier tells us.
		var merged []interval
		for _, iv := range intervals {
			r, last := ceilDiv(sub(mul(iv.lo, s), top), n), floorDiv(sub(mul(iv.hi, s), b2), n)
			for ; r.Cmp(last) <= 0; r.Add(r, one) {
				rn := mul(r, n)
				lo, hi := ceilDiv(add(b2, rn), s), floorDiv(add(top, rn), s)
				if lo.Cmp(iv.lo) < 0 {
					lo = iv.lo
				}
				if hi.Cmp(iv.hi) > 0 {
					hi = iv.hi
				}
				if lo.Cmp(hi) <= 0 {
					merged = append(merged, interval{lo, hi})
				}
			}
		}
		slices.SortFunc(merged, func(x, y interval) int { return cmp.Or(x.lo.Cmp(y.lo), x.hi.Cmp(y.hi)) })
		intervals = nil
		for _, iv := range merged { // union of overlapping intervals
			if k := len(intervals) - 1; k >= 0 && iv.lo.Cmp(add(intervals[k].hi, one)) <= 0 {
				if iv.hi.Cmp(intervals[k].hi) > 0 {
					intervals[k].hi = iv.hi
				}
			} else {
				intervals = append(intervals, iv)
			}
		}

		width := new(big.Int)
		for _, iv := range intervals {
			width.Add(width, sub(iv.hi, iv.lo))
		}
		steps = append(steps, M{"round": i, "phase": phase, "s_bits": s.BitLen(),
			"intervals": len(intervals), "width_bits": width.BitLen()})
		if len(intervals) == 1 && intervals[0].lo.Cmp(intervals[0].hi) == 0 {
			return intervals[0].lo, steps
		}
	}
}

// pkcs1Unpad drops everything up to the first zero byte after the 00 02 header.
func pkcs1Unpad(block []byte) []byte {
	end := bytes.IndexByte(block[2:], 0)
	if end < 0 {
		panic("no padding terminator")
	}
	return block[2+end+1:]
}

// bb98Run generates a key, encrypts the padded message and recovers it through the oracle.
func bb98Run(seed uint32, primeBits int, message string) (string, M) {
	rng := newRng(seed)
	key := rsaKeygen(rng, primeBits)
	n, e := key.n, key.e
	size := (n.BitLen() + 7) / 8
	padded := pkcs1Pad(rng, []byte(message), size)
	c := modpow(fromBytes(padded), e, n)

	oracle := newPaddingOracle(key)
	m, steps := bb98Attack(n, e, c, oracle.conforming)
	block := m.FillBytes(make([]byte, size))
	text := string(pkcs1Unpad(block))
	maxIntervals := 0
	for _, step := range steps {
		maxIntervals = max(maxIntervals, step["intervals"].(int))
	}
	return text, M{
		"modulus_bits":    n.BitLen(),
		"padded":          hex.EncodeToString(padded),
		"steps":           steps,
		"rounds":          len(steps),
		"queries":         oracle.calls,
		"max_intervals":   maxIntervals,
		"recovered_block": hex.EncodeToString(block),
		"message":         text,
		"correct":         bytes.Equal(block, padded),
	}
}
