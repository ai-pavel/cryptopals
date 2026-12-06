// Challenge 25 — Break "random access read/write" AES CTR.
//
// An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
// ciphertext makes it return the keystream itself.
package main

import (
	"bytes"
	"encoding/hex"
	"strings"
)

const nonce25 = 0

var key25 = newRng(25).bytes(16)

// edit25 is the exposed API: replace plaintext bytes at offset and return the new ciphertext.
func edit25(ct []byte, offset int, newText []byte) []byte {
	plain := ctr(key25, nonce25, ct)
	copy(plain[offset:], newText)
	return ctr(key25, nonce25, plain)
}

func solve25() (string, M) {
	secret := mustUnpad(ecbDecrypt([]byte("YELLOW SUBMARINE"), readBase64("data/25.txt")))
	ct := ctr(key25, nonce25, secret)

	keystream := edit25(ct, 0, make([]byte, len(ct))) // zeros XOR keystream = keystream
	recovered := xorRepeat(ct, keystream)

	text := string(recovered)
	firstLine, _, _ := strings.Cut(text, "\n")
	return firstLine, M{
		"length":          len(ct),
		"ciphertext_head": hex.EncodeToString(ct[:32]),
		"keystream_head":  hex.EncodeToString(keystream[:32]),
		"plaintext_head":  hex.EncodeToString(recovered[:32]),
		"edits":           1,
		"plaintext":       text,
		"correct":         bytes.Equal(recovered, secret),
	}
}
