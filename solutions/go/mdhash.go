// A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.
//
// The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
// Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
)

var (
	mdCiphers = map[int]cipher.Block{}
	mdCalls   int // how many times the compression function ran
)

func mdCompress(h int, block []byte, bits int) int {
	mdCalls++
	c, ok := mdCiphers[h]
	if !ok {
		var key [aes.BlockSize]byte
		binary.BigEndian.PutUint32(key[:], uint32(h))
		var err error
		c, err = aes.NewCipher(key[:])
		check(err)
		mdCiphers[h] = c
	}
	var out [aes.BlockSize]byte
	c.Encrypt(out[:], block)
	return int(binary.BigEndian.Uint32(out[:]) >> (32 - bits))
}

// mdBlock is the i-th candidate message block: just the counter as 16 bytes.
func mdBlock(i int) []byte {
	out := make([]byte, aes.BlockSize)
	binary.BigEndian.PutUint64(out[8:], uint64(i))
	return out
}

// mdAbsorb runs whole 16-byte blocks through the compression function, without the final padding.
func mdAbsorb(h int, data []byte, bits int) int {
	for i := 0; i < len(data); i += aes.BlockSize {
		h = mdCompress(h, data[i:i+aes.BlockSize], bits)
	}
	return h
}

// mdFinish adds the padding block. It carries the message length — the Merkle–Damgård strengthening.
func mdFinish(h, totalLen, bits int) int {
	return mdCompress(h, mdBlock(totalLen), bits)
}

func mdHash(data []byte, h, bits int) int {
	return mdFinish(mdAbsorb(h, data, bits), len(data), bits)
}

// collide finds block numbers a, b with C(h1, block(a)) == C(h2, block(b)).
//
// Returns them with the common output and the number of candidates tried.
// With h1 == h2 it finds two different blocks.
func collide(h1, h2, bits int) (a, b, out, tries int) {
	seen1, seen2 := map[int]int{}, map[int]int{} // output -> the first block that produced it
	for t := 0; ; t++ {
		x := mdCompress(h1, mdBlock(t), bits)
		if h1 == h2 {
			if first, ok := seen1[x]; ok {
				return first, t, x, t + 1
			}
			seen1[x] = t
			continue
		}
		y := mdCompress(h2, mdBlock(t), bits)
		if _, ok := seen1[x]; !ok {
			seen1[x] = t
		}
		if _, ok := seen2[y]; !ok {
			seen2[y] = t
		}
		if other, ok := seen2[x]; ok {
			return t, other, x, t + 1
		}
		if other, ok := seen1[y]; ok {
			return other, t, y, t + 1
		}
	}
}
