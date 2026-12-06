// Challenge 18 — Implement CTR, the stream cipher mode.
package main

import (
	"bytes"
	"crypto/aes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
)

const key18 = "YELLOW SUBMARINE"

var ciphertext18, _ = base64.StdEncoding.DecodeString(
	"L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==")

func solve18() (string, M) {
	block, err := aes.NewCipher([]byte(key18))
	check(err)
	var steps []M
	var plain []byte
	for i, ct := range blocks(ciphertext18) {
		counter := make([]byte, 16) // nonce || block number
		binary.LittleEndian.PutUint64(counter[8:], uint64(i))
		stream := make([]byte, 16)
		block.Encrypt(stream, counter)
		stream = stream[:len(ct)]
		pt := xorRepeat(ct, stream)
		plain = append(plain, pt...)
		steps = append(steps, M{"counter": hex.EncodeToString(counter),
			"keystream": hex.EncodeToString(stream), "ct": hex.EncodeToString(ct),
			"pt": hex.EncodeToString(pt)})
	}
	text := string(plain)
	return text, M{
		"key":       key18,
		"nonce":     0,
		"steps":     steps,
		"plaintext": text,
		// the library-style helper agrees
		"roundtrip": bytes.Equal(ctr([]byte(key18), 0, plain), ciphertext18),
	}
}
