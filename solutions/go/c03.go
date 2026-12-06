// Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text.
package main

import "encoding/hex"

const input03 = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"

func solve03() (string, M) {
	ct := unhex(input03)
	candidates := make([]M, 256)
	best, bestScore := 0, 0
	for key := range candidates {
		text := xorSingle(ct, byte(key))
		sc := score(text)
		candidates[key] = M{"key": key, "score": sc, "text_hex": hex.EncodeToString(text)}
		if key == 0 || sc > bestScore {
			best, bestScore = key, sc
		}
	}
	plaintext := string(xorSingle(ct, byte(best)))
	return plaintext, M{
		"ciphertext": input03,
		"candidates": candidates,
		"best_key":   best,
		"plaintext":  plaintext,
	}
}
