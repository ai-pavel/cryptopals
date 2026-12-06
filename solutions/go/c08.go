// Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away.
package main

import "strconv"

func solve08() (string, M) {
	lines := readLines("data/8.txt")
	perLine := make([]M, len(lines))
	win, winRepeats := 0, 0
	for i, line := range lines {
		blocks := chunks(line, 32)
		unique := map[string]bool{}
		for _, b := range blocks {
			unique[b] = true
		}
		repeats := len(blocks) - len(unique)
		perLine[i] = M{"line": i + 1, "repeats": repeats}
		if repeats > winRepeats {
			win, winRepeats = i, repeats
		}
	}
	return strconv.Itoa(win + 1), M{
		"per_line": perLine,
		"winner":   M{"line": win + 1, "blocks": chunks(lines[win], 32)},
	}
}
