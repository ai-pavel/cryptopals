// Challenge 12 — Byte-at-a-time ECB decryption (Simple).
//
// The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
// byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
)

var secret12, _ = base64.StdEncoding.DecodeString(
	"Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg" +
		"aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq" +
		"dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg" +
		"YnkK")

func makeOracle12() func([]byte) []byte {
	key := newRng(12).bytes(16)
	return func(data []byte) []byte {
		return ecbEncrypt(key, pkcs7Pad(slices.Concat(data, secret12), 16))
	}
}

// fill returns n identical filler bytes.
func fill(n int) []byte {
	return bytes.Repeat([]byte("A"), n)
}

// dictionary is all 256 candidate blocks: the known tail followed by every possible byte.
func dictionary(tail []byte) []byte {
	var out []byte
	for c := 0; c < 256; c++ {
		out = append(append(out, tail...), byte(c))
	}
	return out
}

// indexOf is the index of the first block equal to target, or -1.
func indexOf(bs [][]byte, target []byte) int {
	return slices.IndexFunc(bs, func(b []byte) bool { return bytes.Equal(b, target) })
}

func solve12() (string, M) {
	oracle := makeOracle12()

	// 1. Block size and secret length: grow the input until the ciphertext gets longer.
	base := len(oracle(nil))
	probe := []M{{"n": 0, "len": base}}
	n, grown := 0, base
	for grown == base {
		n++
		grown = len(oracle(fill(n)))
		probe = append(probe, M{"n": n, "len": grown})
	}
	blockSize := grown - base
	secretLen := base - n

	// 2. Confirm ECB: identical input blocks must give identical output blocks.
	isECB := countRepeats(oracle(fill(3*blockSize))) > 0

	// 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
	//    followed by the padding that puts the unknown byte at the end of a block.
	var recovered []byte
	var steps []M
	for i := 0; i < secretLen; i++ {
		pad := blockSize - 1 - i%blockSize
		known := append(fill(pad), recovered...)
		tail := known[len(known)-(blockSize-1):] // the 15 known bytes before the unknown one
		out := blocks(oracle(append(dictionary(tail), fill(pad)...)))
		target := out[256+i/blockSize]
		b := indexOf(out, target) // which candidate block equals the target block
		recovered = append(recovered, byte(b))
		steps = append(steps, M{"i": i, "pad": pad, "block": i / blockSize,
			"tail": hex.EncodeToString(tail), "target": hex.EncodeToString(target), "byte": b})
	}

	text := string(recovered)
	firstLine, _, _ := strings.Cut(text, "\n")
	return firstLine, M{
		"probe":      probe,
		"block_size": blockSize,
		"secret_len": secretLen,
		"is_ecb":     isECB,
		"steps":      steps,
		"recovered":  text,
	}
}
