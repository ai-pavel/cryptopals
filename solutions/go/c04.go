// Challenge 4 — Detect single-character XOR: find the one encrypted line.
package main

func solve04() (string, M) {
	lines := readLines("data/4.txt")
	perLine := make([]M, len(lines))
	win, winKey, winScore := 0, 0, 0
	for i, line := range lines {
		key, sc := bestSingle(unhex(line))
		perLine[i] = M{"line": i + 1, "key": key, "score": sc}
		if i == 0 || sc > winScore {
			win, winKey, winScore = i, key, sc
		}
	}
	plaintext := string(xorSingle(unhex(lines[win]), byte(winKey)))
	return plaintext, M{
		"per_line": perLine,
		"winner": M{"line": win + 1, "key": winKey, "ciphertext": lines[win],
			"plaintext": plaintext},
	}
}
