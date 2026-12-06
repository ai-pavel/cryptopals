// Challenge 7 — AES in ECB mode: every block is decrypted independently.
package main

import (
	"crypto/aes"
	"encoding/hex"
	"strings"
)

const key07 = "YELLOW SUBMARINE"

// ecbDecrypt: the block transform comes from crypto/aes, the ECB mode is ours.
func ecbDecrypt(key, data []byte) []byte {
	block, err := aes.NewCipher(key)
	check(err)
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Decrypt(out[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}
	return out
}

func solve07() (string, M) {
	ct := readBase64("data/7.txt")
	padded := ecbDecrypt([]byte(key07), ct)
	plaintext := string(padded[:len(padded)-int(padded[len(padded)-1])]) // strip PKCS#7
	var blocks []M
	for i := 0; i < len(ct); i += 16 {
		blocks = append(blocks, M{"ciphertext": hex.EncodeToString(ct[i : i+16]),
			"plaintext": hex.EncodeToString(padded[i : i+16])})
	}
	firstLine, _, _ := strings.Cut(plaintext, "\n")
	return firstLine, M{"key": key07, "blocks": blocks, "plaintext": plaintext}
}
