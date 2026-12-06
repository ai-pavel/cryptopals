// Challenge 30 — Break an MD4 keyed MAC using length extension.
//
// The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
)

const (
	message30 = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
	extra30   = ";admin=true"
)

var (
	rng30 = newRng(30)
	key30 = rng30.bytes(rng30.randint(4, 24))
)

func verify30(message, tag []byte) bool {
	return bytes.Equal(md4(slices.Concat(key30, message)), tag)
}

func solve30() (string, M) {
	tag := md4(slices.Concat(key30, []byte(message30)))
	var registers [4]uint32
	for i := range registers {
		registers[i] = binary.LittleEndian.Uint32(tag[4*i:])
	}

	var steps []M
	var forgedMessage, forgedTag []byte
	keyLen := 0
	for ; keyLen <= 32; keyLen++ {
		glue := mdPadding(keyLen+len(message30), false)
		candidate := slices.Concat([]byte(message30), glue, []byte(extra30))
		newTag := md4Resume([]byte(extra30), registers, keyLen+len(message30)+len(glue))
		ok := verify30(candidate, newTag)
		steps = append(steps, M{"key_len": keyLen, "glue_len": len(glue),
			"tag": hex.EncodeToString(newTag), "valid": ok})
		if ok {
			forgedMessage, forgedTag = candidate, newTag
			break
		}
	}
	keyLen = min(keyLen, 32)

	return hex.EncodeToString(forgedTag), M{
		"test_vector": M{"input": "abc", "md4": hex.EncodeToString(md4([]byte("abc"))),
			"expected": "a448017aaf21d8525fc10ae87aa6729d"},
		"message":         message30,
		"extra":           extra30,
		"original_tag":    hex.EncodeToString(tag),
		"registers":       registers,
		"steps":           steps,
		"key_len":         keyLen,
		"key_len_correct": keyLen == len(key30),
		"forged_message":  hex.EncodeToString(forgedMessage),
		"forged_tag":      hex.EncodeToString(forgedTag),
		"accepted":        verify30(forgedMessage, forgedTag),
	}
}
