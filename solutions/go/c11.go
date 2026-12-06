// Challenge 11 — An ECB/CBC detection oracle.
//
// The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
// identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
package main

import (
	"bytes"
	"fmt"
	"slices"
)

const trials11 = 16

// Long enough to give two identical blocks after any 5-10 byte prefix.
var probe11 = bytes.Repeat([]byte("A"), 48)

// oracle11 returns the ciphertext and, for checking only, what the oracle secretly did.
func oracle11(rng *Rng, data []byte) ([]byte, M) {
	key := rng.bytes(16)
	prefix := rng.bytes(rng.randint(5, 10))
	suffix := rng.bytes(rng.randint(5, 10))
	padded := pkcs7Pad(slices.Concat(prefix, data, suffix), 16)
	secret := M{"mode": "ECB", "prefix_len": len(prefix), "suffix_len": len(suffix)}
	if rng.randint(0, 1) == 0 {
		return ecbEncrypt(key, padded), secret
	}
	secret["mode"] = "CBC"
	iv := rng.bytes(16)
	return cbcEncrypt(key, iv, padded), secret
}

func detect11(ct []byte) string {
	if countRepeats(ct) > 0 {
		return "ECB"
	}
	return "CBC"
}

func solve11() (string, M) {
	rng := newRng(11)
	var steps []M
	correct := 0
	for trial := 1; trial <= trials11; trial++ {
		ct, step := oracle11(rng, probe11)
		guess := detect11(ct)
		if guess == step["mode"] {
			correct++
		}
		step["trial"], step["blocks"] = trial, hexBlocks(ct)
		step["repeats"], step["guess"] = countRepeats(ct), guess
		steps = append(steps, step)
	}
	return fmt.Sprintf("%d/%d", correct, trials11),
		M{"probe_len": len(probe11), "steps": steps, "correct": correct}
}
