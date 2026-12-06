// Challenge 5 — Implement repeating-key XOR.
package main

import "encoding/hex"

const (
	plaintext05 = "Burning 'em, if you ain't quick and nimble\n" +
		"I go crazy when I hear a cymbal"
	key05 = "ICE"
)

func solve05() (string, M) {
	ct := hex.EncodeToString(xorRepeat([]byte(plaintext05), []byte(key05)))
	return ct, M{"plaintext": plaintext05, "key": key05, "ciphertext": ct}
}
