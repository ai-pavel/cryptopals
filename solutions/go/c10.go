// Challenge 10 — Implement CBC mode on top of the single-block AES primitive.
package main

import (
	"bytes"
	"crypto/aes"
	"encoding/hex"
	"strings"
)

const key10 = "YELLOW SUBMARINE"

func solve10() (string, M) {
	ct := readBase64("data/10.txt")
	iv := make([]byte, aes.BlockSize)

	block, err := aes.NewCipher([]byte(key10))
	check(err)
	var steps []M
	var padded []byte
	prev := iv
	for _, c := range blocks(ct) {
		dec := make([]byte, aes.BlockSize)
		block.Decrypt(dec, c)      // AES^-1 of the ciphertext block
		pt := xorRepeat(dec, prev) // XOR with the previous ciphertext block
		steps = append(steps, M{"ct": hex.EncodeToString(c), "dec": hex.EncodeToString(dec),
			"prev": hex.EncodeToString(prev), "pt": hex.EncodeToString(pt)})
		padded = append(padded, pt...)
		prev = c
	}
	plaintext := string(mustUnpad(padded))

	firstLine, _, _ := strings.Cut(plaintext, "\n")
	return firstLine, M{
		"key":       key10,
		"iv":        hex.EncodeToString(iv),
		"steps":     steps,
		"plaintext": plaintext,
		"roundtrip": bytes.Equal(cbcEncrypt([]byte(key10), iv, padded), ct), // encrypting again gives the file back
	}
}
