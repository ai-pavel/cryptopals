// Challenge 29 — Break a SHA-1 keyed MAC using length extension.
//
// A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
// a valid MAC for key || message || padding || extra without ever knowing the key.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
)

const (
	message29 = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
	extra29   = ";admin=true"
)

var (
	rng29 = newRng(29)
	key29 = rng29.bytes(rng29.randint(4, 24)) // the attacker knows neither the key nor its length
)

func verify29(message, tag []byte) bool {
	return bytes.Equal(sha1(slices.Concat(key29, message)), tag)
}

func solve29() (string, M) {
	tag := sha1(slices.Concat(key29, []byte(message29)))
	var registers [5]uint32 // the digest is the internal state a..e
	for i := range registers {
		registers[i] = binary.BigEndian.Uint32(tag[4*i:])
	}

	var steps []M
	var forgedMessage, forgedTag []byte
	keyLen := 0
	for ; keyLen <= 32; keyLen++ {
		glue := mdPadding(keyLen+len(message29), true) // padding the server's hash already absorbed
		candidate := slices.Concat([]byte(message29), glue, []byte(extra29))
		newTag := sha1Resume([]byte(extra29), registers, keyLen+len(message29)+len(glue))
		ok := verify29(candidate, newTag)
		steps = append(steps, M{"key_len": keyLen, "glue_len": len(glue),
			"tag": hex.EncodeToString(newTag), "valid": ok})
		if ok {
			forgedMessage, forgedTag = candidate, newTag
			break
		}
	}
	keyLen = min(keyLen, 32)

	return hex.EncodeToString(forgedTag), M{
		"message":         message29,
		"extra":           extra29,
		"original_tag":    hex.EncodeToString(tag),
		"registers":       registers,
		"steps":           steps,
		"key_len":         keyLen,
		"key_len_correct": keyLen == len(key29),
		"forged_message":  hex.EncodeToString(forgedMessage),
		"forged_tag":      hex.EncodeToString(forgedTag),
		"accepted":        verify29(forgedMessage, forgedTag),
	}
}
