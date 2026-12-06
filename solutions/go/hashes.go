// SHA-1, MD4 and HMAC written from the specifications.
//
// Both hash functions can be resumed from a given internal state, which is what a
// length-extension attack needs.
package main

import (
	"bytes"
	"encoding/binary"
	"math/bits"
)

var (
	sha1Init = [5]uint32{0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}
	md4Init  = [4]uint32{0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476}
)

// mdPadding is the Merkle–Damgård padding for a message of totalLen bytes:
// 0x80, zeros, 64-bit bit length.
func mdPadding(totalLen int, bigEndian bool) []byte {
	zeros := ((55-totalLen)%64 + 64) % 64
	pad := make([]byte, 1+zeros+8)
	pad[0] = 0x80
	if bigEndian {
		binary.BigEndian.PutUint64(pad[1+zeros:], uint64(totalLen)*8)
	} else {
		binary.LittleEndian.PutUint64(pad[1+zeros:], uint64(totalLen)*8)
	}
	return pad
}

func sha1Compress(state [5]uint32, block []byte) [5]uint32 {
	var w [80]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block[4*i:])
	}
	for i := 16; i < 80; i++ {
		w[i] = bits.RotateLeft32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1)
	}
	a, b, c, d, e := state[0], state[1], state[2], state[3], state[4]
	for i, wi := range w {
		var f, k uint32
		switch {
		case i < 20:
			f, k = (b&c)|(^b&d), 0x5A827999
		case i < 40:
			f, k = b^c^d, 0x6ED9EBA1
		case i < 60:
			f, k = (b&c)|(b&d)|(c&d), 0x8F1BBCDC
		default:
			f, k = b^c^d, 0xCA62C1D6
		}
		a, b, c, d, e = bits.RotateLeft32(a, 5)+f+e+k+wi, a, bits.RotateLeft32(b, 30), c, d
	}
	return [5]uint32{state[0] + a, state[1] + b, state[2] + c, state[3] + d, state[4] + e}
}

// sha1 is the SHA-1 of data.
func sha1(data []byte) []byte {
	return sha1Resume(data, sha1Init, 0)
}

// sha1Resume continues a hash that is in the given state after absorbing priorLen bytes.
func sha1Resume(data []byte, state [5]uint32, priorLen int) []byte {
	data = append(bytes.Clone(data), mdPadding(priorLen+len(data), true)...)
	for i := 0; i < len(data); i += 64 {
		state = sha1Compress(state, data[i:i+64])
	}
	out := make([]byte, 0, 20)
	for _, s := range state {
		out = binary.BigEndian.AppendUint32(out, s)
	}
	return out
}

func md4Compress(state [4]uint32, block []byte) [4]uint32 {
	var x [16]uint32
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(block[4*i:])
	}
	type mix func(b, c, d uint32) uint32
	rounds := []struct {
		f      mix
		order  [16]int
		shifts [4]int
		add    uint32
	}{
		{func(b, c, d uint32) uint32 { return (b & c) | (^b & d) },
			[16]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}, [4]int{3, 7, 11, 19}, 0},
		{func(b, c, d uint32) uint32 { return (b & c) | (b & d) | (c & d) },
			[16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}, [4]int{3, 5, 9, 13}, 0x5A827999},
		{func(b, c, d uint32) uint32 { return b ^ c ^ d },
			[16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}, [4]int{3, 9, 11, 15}, 0x6ED9EBA1},
	}
	a, b, c, d := state[0], state[1], state[2], state[3]
	for _, r := range rounds {
		step := func(a, b, c, d uint32, i, s int) uint32 {
			return bits.RotateLeft32(a+r.f(b, c, d)+x[r.order[i]]+r.add, r.shifts[s])
		}
		for i := 0; i < 16; i += 4 {
			a = step(a, b, c, d, i, 0)
			d = step(d, a, b, c, i+1, 1)
			c = step(c, d, a, b, i+2, 2)
			b = step(b, c, d, a, i+3, 3)
		}
	}
	return [4]uint32{state[0] + a, state[1] + b, state[2] + c, state[3] + d}
}

// md4 is the MD4 of data.
func md4(data []byte) []byte {
	return md4Resume(data, md4Init, 0)
}

// md4Resume continues a hash that is in the given state after absorbing priorLen bytes.
func md4Resume(data []byte, state [4]uint32, priorLen int) []byte {
	data = append(bytes.Clone(data), mdPadding(priorLen+len(data), false)...)
	for i := 0; i < len(data); i += 64 {
		state = md4Compress(state, data[i:i+64])
	}
	out := make([]byte, 0, 16)
	for _, s := range state {
		out = binary.LittleEndian.AppendUint32(out, s)
	}
	return out
}

func hmacSHA1(key, message []byte) []byte {
	if len(key) > 64 {
		key = sha1(key)
	}
	key = append(bytes.Clone(key), make([]byte, 64-len(key))...)
	inner := sha1(append(xorSingle(key, 0x36), message...))
	return sha1(append(xorSingle(key, 0x5C), inner...))
}
