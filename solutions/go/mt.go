// MT19937 (32-bit Mersenne Twister), written from the reference pseudocode.
package main

import "encoding/binary"

const mtN, mtM = 624, 397

// temperStages returns the four tempering steps one by one so they can be shown.
func temperStages(y uint32) []uint32 {
	y1 := y ^ y>>11
	y2 := y1 ^ y1<<7&0x9D2C5680
	y3 := y2 ^ y2<<15&0xEFC60000
	y4 := y3 ^ y3>>18
	return []uint32{y1, y2, y3, y4}
}

func temper(y uint32) uint32 {
	return temperStages(y)[3]
}

// untemperStages inverts the tempering steps in reverse order; returns each intermediate value.
func untemperStages(y uint32) []uint32 {
	y3 := y ^ y>>18              // a shift by >= 16 undoes itself in one step
	y2 := y3 ^ y3<<15&0xEFC60000 // same for a left shift by 15 with this mask
	y1 := y2
	for range 4 { // a 7-bit shift needs 32/7 rounds to propagate
		y1 = y2 ^ y1<<7&0x9D2C5680
	}
	y0 := y1
	for range 2 { // an 11-bit shift needs 32/11 rounds
		y0 = y1 ^ y0>>11
	}
	return []uint32{y3, y2, y1, y0}
}

func untemper(y uint32) uint32 {
	return untemperStages(y)[3]
}

type MT19937 struct {
	mt    [mtN]uint32
	index int
}

func newMT(seed uint32) *MT19937 {
	g := &MT19937{index: mtN}
	g.mt[0] = seed
	for i := 1; i < mtN; i++ {
		prev := g.mt[i-1]
		g.mt[i] = 1812433253*(prev^prev>>30) + uint32(i)
	}
	return g
}

// mtFromState is a generator that continues from a full 624-word state (used to clone one).
func mtFromState(state []uint32) *MT19937 {
	g := &MT19937{index: mtN}
	copy(g.mt[:], state)
	return g
}

func (g *MT19937) twist() {
	for i := range g.mt {
		y := g.mt[i]&0x80000000 | g.mt[(i+1)%mtN]&0x7FFFFFFF
		g.mt[i] = g.mt[(i+mtM)%mtN] ^ y>>1
		if y&1 != 0 {
			g.mt[i] ^= 0x9908B0DF
		}
	}
	g.index = 0
}

// raw is the next state word before tempering.
func (g *MT19937) raw() uint32 {
	if g.index >= mtN {
		g.twist()
	}
	g.index++
	return g.mt[g.index-1]
}

func (g *MT19937) next() uint32 {
	return temper(g.raw())
}

// mtKeystream returns n keystream bytes: each 32-bit output contributes 4 bytes,
// least significant first.
func mtKeystream(seed uint32, n int) []byte {
	g := newMT(seed)
	var out []byte
	for len(out) < n {
		out = binary.LittleEndian.AppendUint32(out, g.next())
	}
	return out[:n]
}

func mtCrypt(seed uint32, data []byte) []byte {
	return xorRepeat(data, mtKeystream(seed, len(data)))
}
