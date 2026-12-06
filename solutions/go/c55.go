// Challenge 55 — MD4 Collisions (Wang's attack).
//
// Wang et al. found a pair of message differences that cancel out inside MD4, provided the
// intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
// forced by adjusting message words; the rest must hold by chance, so we try many messages.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
)

const (
	// Where the search starts. The offset was picked in advance so that the run is short; see typicalTrials55.
	base55          = 2_792_404
	typicalTrials55 = 1 << 22
)

var shifts55 = [4]int{3, 7, 11, 19}

// First-round conditions, in the paper's notation (bits counted from 1). For each of the sixteen
// steps a1, d1, c1, b1, a2, ...: bits that must be 0, bits that must be 1, and bits that must
// equal the same bit of the previous step's value.
var round1Conds55 = [16]struct{ zeros, ones, equal []int }{
	{nil, nil, []int{7}},                                          // a1
	{[]int{7}, nil, []int{8, 11}},                                 // d1
	{[]int{11}, []int{7, 8}, []int{26}},                           // c1
	{[]int{8, 11, 26}, []int{7}, nil},                             // b1
	{[]int{26}, []int{8, 11}, []int{14}},                          // a2
	{[]int{14}, []int{26}, []int{19, 20, 21, 22}},                 // d2
	{[]int{14, 19, 20, 22}, []int{21}, []int{13, 15}},             // c2
	{[]int{15, 19, 20, 21, 22}, []int{13, 14}, []int{17}},         // b2
	{[]int{17, 19, 20, 21}, []int{13, 14, 15, 22}, []int{23, 26}}, // a3
	{[]int{17, 20, 23}, []int{13, 14, 15, 21, 22, 26}, []int{30}}, // d3
	{[]int{20, 21, 22, 23, 26}, []int{17, 30}, []int{32}},         // c3
	{[]int{20, 30, 32}, []int{21, 22, 26}, []int{23}},             // b3
	{[]int{23, 26, 32}, []int{30}, []int{27, 29}},                 // a4
	{[]int{23, 26, 30}, []int{27, 29, 32}, nil},                   // d4
	{[]int{27, 29, 30}, []int{23, 26}, []int{19}},                 // c4
	{[]int{19, 30}, []int{26, 27, 29}, nil},                       // b4
}

// Conditions on a5, the first step of round two: the bit and its required value (-1 for "equal to c4").
var a5Conds55 = []struct{ bit, required int }{{19, -1}, {26, 1}, {27, 0}, {29, 1}, {32, 1}}

func rotr(x uint32, n int) uint32 { return bits.RotateLeft32(x, -n) }

func f55(x, y, z uint32) uint32 { return (x & y) | (^x & z) }

func g55(x, y, z uint32) uint32 { return (x & y) | (x & z) | (y & z) }

// massage55 adjusts the message so every first-round condition and the a5 conditions hold.
//
// Returns the new message words and how many first-round conditions had to be corrected.
func massage55(m [16]uint32) ([16]uint32, int) {
	q := []uint32{md4Init[0], md4Init[3], md4Init[2], md4Init[1]} // a0, d0, c0, b0: the chain in step order
	fixed := 0
	for i, cond := range round1Conds55 {
		a, b, c, d := q[i], q[i+3], q[i+2], q[i+1]
		value := bits.RotateLeft32(a+f55(b, c, d)+m[i], shifts55[i%4])
		want := value
		for _, bit := range cond.zeros {
			want &^= 1 << (bit - 1)
		}
		for _, bit := range cond.ones {
			want |= 1 << (bit - 1)
		}
		for _, bit := range cond.equal {
			mask := uint32(1) << (bit - 1)
			want = want&^mask | b&mask
		}
		fixed += bits.OnesCount32(value ^ want)
		m[i] = rotr(want, shifts55[i%4]) - a - f55(b, c, d) // the word that produces `want`
		q = append(q, want)
	}

	// a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
	// bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
	a1, d1, c1, b1, a2 := q[4], q[5], q[6], q[7], q[8]
	a4, d4, c4, b4 := q[16], q[17], q[18], q[19]
	for _, cond := range a5Conds55 {
		a5 := bits.RotateLeft32(a4+g55(b4, c4, d4)+m[0]+0x5A827999, 3)
		target := uint32(cond.required)
		if cond.required < 0 {
			target = c4 >> (cond.bit - 1) & 1
		}
		if a5>>(cond.bit-1)&1 != target {
			a1 ^= 1 << (cond.bit - 1)
			m[0] = rotr(a1, 3) - q[0] - f55(q[3], q[2], q[1])
			m[1] = rotr(d1, 7) - q[1] - f55(a1, q[3], q[2])
			m[2] = rotr(c1, 11) - q[2] - f55(d1, a1, q[3])
			m[3] = rotr(b1, 19) - q[3] - f55(c1, d1, a1)
			m[4] = rotr(a2, 3) - a1 - f55(b1, c1, d1)
		}
	}
	return m, fixed
}

// sister55 applies Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16.
func sister55(m [16]uint32) [16]uint32 {
	m[1] += 1 << 31
	m[2] += 1<<31 - 1<<28
	m[12] -= 1 << 16
	return m
}

// pack55 serializes the message words as a 64-byte little-endian block.
func pack55(m [16]uint32) []byte {
	out := make([]byte, 0, 64)
	for _, word := range m {
		out = binary.LittleEndian.AppendUint32(out, word)
	}
	return out
}

// attempt55 is trial number t: a pseudo-random block, massaged; ok reports whether the pair collides.
func attempt55(t int) (m, m2 [16]uint32, fixed int, ok bool) {
	rng := newRng(uint32(base55 + t))
	for i := range m {
		m[i] = rng.u32()
	}
	m, fixed = massage55(m)
	m2 = sister55(m)
	return m, m2, fixed, md4Compress(md4Init, pack55(m)) == md4Compress(md4Init, pack55(m2))
}

func solve55() (string, M) {
	t := 0
	m, m2, fixed, ok := attempt55(t)
	for !ok {
		t++
		m, m2, fixed, ok = attempt55(t)
	}
	blockA, blockB := pack55(m), pack55(m2)
	hashA, hashB := md4(blockA), md4(blockB)

	conditions := 0
	for _, cond := range round1Conds55 {
		conditions += len(cond.zeros) + len(cond.ones) + len(cond.equal)
	}
	differing := []int{}
	for i := range m {
		if m[i] != m2[i] {
			differing = append(differing, i)
		}
	}
	return hex.EncodeToString(hashA), M{
		"trials":            t + 1,
		"typical_trials":    typicalTrials55,
		"conditions_round1": conditions,
		"conditions_fixed":  fixed,
		"message_a":         hex.EncodeToString(blockA),
		"message_b":         hex.EncodeToString(blockB),
		"words_a":           m,
		"words_b":           m2,
		"differing_words":   differing,
		"hash_a":            hex.EncodeToString(hashA),
		"hash_b":            hex.EncodeToString(hashB),
		"collision":         !bytes.Equal(blockA, blockB) && bytes.Equal(hashA, hashB),
	}
}
