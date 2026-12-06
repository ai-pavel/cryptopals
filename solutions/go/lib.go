// Shared primitives for the cryptopals solutions (Go).
package main

import (
	"encoding/base64"
	"encoding/hex"
	"math/bits"
	"os"
	"strings"
)

// M is a JSON object of the trace.
type M = map[string]any

// English letter frequencies in per mille; the space is the most frequent character.
var freq = map[byte]int{
	'a': 82, 'b': 15, 'c': 28, 'd': 43, 'e': 127, 'f': 22, 'g': 20, 'h': 61,
	'i': 70, 'j': 2, 'k': 8, 'l': 40, 'm': 24, 'n': 67, 'o': 75, 'p': 19,
	'q': 1, 'r': 60, 's': 63, 't': 91, 'u': 28, 'v': 10, 'w': 24, 'x': 2,
	'y': 20, 'z': 1, ' ': 130,
}

const penalty = -200 // non-printable byte

var byteScore = func() (t [256]int) {
	for b := range t {
		switch {
		case b >= 'A' && b <= 'Z':
			t[b] = freq[byte(b)+32]
		case b == '\n' || (b >= 32 && b <= 126):
			t[b] = freq[byte(b)]
		default:
			t[b] = penalty
		}
	}
	return
}()

// score is an integer measure of how English-like the data is, identical in every language.
func score(data []byte) int {
	total := 0
	for _, b := range data {
		total += byteScore[b]
	}
	return total
}

func xorSingle(data []byte, key byte) []byte {
	return xorRepeat(data, []byte{key})
}

func xorRepeat(data, key []byte) []byte {
	out := make([]byte, len(data))
	for i, b := range data {
		out[i] = b ^ key[i%len(key)]
	}
	return out
}

// bestSingle finds the best single-byte key. On a tie the smaller key wins.
func bestSingle(data []byte) (bestKey, bestScore int) {
	bestScore = score(data)
	for key := 1; key < 256; key++ {
		if s := score(xorSingle(data, byte(key))); s > bestScore {
			bestKey, bestScore = key, s
		}
	}
	return
}

func hamming(a, b []byte) int {
	total := 0
	for i := 0; i < min(len(a), len(b)); i++ {
		total += bits.OnesCount8(a[i] ^ b[i])
	}
	return total
}

// readLines returns the non-empty lines of a file, trimmed.
func readLines(path string) []string {
	raw, err := os.ReadFile(path)
	check(err)
	var lines []string
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// readBase64 reads a file and decodes it from base64 (newlines are ignored).
func readBase64(path string) []byte {
	raw, err := os.ReadFile(path)
	check(err)
	out, err := base64.StdEncoding.DecodeString(string(raw))
	check(err)
	return out
}

func unhex(s string) []byte {
	out, err := hex.DecodeString(s)
	check(err)
	return out
}

// chunks splits a string into pieces of size characters.
func chunks(s string, size int) []string {
	var out []string
	for ; len(s) > size; s = s[size:] {
		out = append(out, s[:size])
	}
	return append(out, s)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}
