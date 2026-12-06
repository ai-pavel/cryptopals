// Challenge 9 — Implement PKCS#7 padding.
package main

import "encoding/hex"

const message09 = "YELLOW SUBMARINE"

func solve09() (string, M) {
	padded := hex.EncodeToString(pkcs7Pad([]byte(message09), 20))
	// For the player: the same message cut to every length, padded to 16-byte blocks.
	var steps []M
	for n := 0; n <= len(message09); n++ {
		out := pkcs7Pad([]byte(message09[:n]), 16)
		steps = append(steps, M{"len": n, "pad": len(out) - n, "padded": hex.EncodeToString(out)})
	}
	return padded, M{
		"message":    message09,
		"block_size": 20,
		"padded":     padded,
		"steps":      steps,
	}
}
