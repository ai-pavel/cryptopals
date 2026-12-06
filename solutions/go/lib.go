// Shared primitives for the cryptopals solutions (Go).
package main

import (
	"bytes"
	"crypto/aes"
	"encoding/base64"
	"encoding/hex"
	"errors"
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

// pkcs7Pad appends N bytes of value N so the length becomes a multiple of size
// (a full block if already aligned).
func pkcs7Pad(data []byte, size int) []byte {
	n := size - len(data)%size
	return append(bytes.Clone(data), bytes.Repeat([]byte{byte(n)}, n)...)
}

// pkcs7Unpad strips PKCS#7 padding; the error names what is malformed.
func pkcs7Unpad(data []byte, size int) ([]byte, error) {
	if len(data) == 0 || len(data)%size != 0 {
		return nil, errors.New("bad_length")
	}
	n := int(data[len(data)-1])
	if n == 0 || n > size {
		return nil, errors.New("bad_value")
	}
	body, pad := data[:len(data)-n], data[len(data)-n:]
	if !bytes.Equal(pad, bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, errors.New("mismatch")
	}
	return body, nil
}

// mustUnpad is pkcs7Unpad for 16-byte blocks when the padding is known to be valid.
func mustUnpad(data []byte) []byte {
	out, err := pkcs7Unpad(data, aes.BlockSize)
	check(err)
	return out
}

// blocks splits data into 16-byte blocks (the last one may be shorter).
func blocks(data []byte) [][]byte {
	var out [][]byte
	for ; len(data) > aes.BlockSize; data = data[aes.BlockSize:] {
		out = append(out, data[:aes.BlockSize])
	}
	return append(out, data)
}

// hexBlocks is blocks with every block hex-encoded.
func hexBlocks(data []byte) []string {
	bs := blocks(data)
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = hex.EncodeToString(b)
	}
	return out
}

// countRepeats is the number of 16-byte blocks that duplicate an earlier block.
func countRepeats(data []byte) int {
	bs := blocks(data)
	unique := map[string]bool{}
	for _, b := range bs {
		unique[string(b)] = true
	}
	return len(bs) - len(unique)
}

// The block transform comes from crypto/aes; the modes below are ours.
// ecbDecrypt lives in c07.go.

func ecbEncrypt(key, data []byte) []byte {
	block, err := aes.NewCipher(key)
	check(err)
	out := make([]byte, len(data))
	for i := 0; i < len(data); i += aes.BlockSize {
		block.Encrypt(out[i:i+aes.BlockSize], data[i:i+aes.BlockSize])
	}
	return out
}

// cbcEncrypt XORs each plaintext block with the previous ciphertext block before encryption.
func cbcEncrypt(key, iv, data []byte) []byte {
	block, err := aes.NewCipher(key)
	check(err)
	out := make([]byte, len(data))
	prev := iv
	for i := 0; i < len(data); i += aes.BlockSize {
		cur := out[i : i+aes.BlockSize]
		block.Encrypt(cur, xorRepeat(data[i:i+aes.BlockSize], prev))
		prev = cur
	}
	return out
}

func cbcDecrypt(key, iv, data []byte) []byte {
	block, err := aes.NewCipher(key)
	check(err)
	out := make([]byte, len(data))
	prev := iv
	for i := 0; i < len(data); i += aes.BlockSize {
		cur := data[i : i+aes.BlockSize]
		block.Decrypt(out[i:i+aes.BlockSize], cur)
		copy(out[i:], xorRepeat(out[i:i+aes.BlockSize], prev))
		prev = cur
	}
	return out
}

// Rng is xorshift32: deterministic "randomness", so every language produces the same trace.
//
// The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
type Rng struct{ x uint32 }

func newRng(seed uint32) *Rng {
	if seed ^= 0x9E3779B9; seed == 0 {
		seed = 1
	}
	return &Rng{seed}
}

func (r *Rng) u32() uint32 {
	r.x ^= r.x << 13
	r.x ^= r.x >> 17
	r.x ^= r.x << 5
	return r.x
}

// randint returns a uniform-ish integer in [lo, hi].
func (r *Rng) randint(lo, hi int) int {
	return lo + int(r.u32()%uint32(hi-lo+1))
}

func (r *Rng) bytes(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(r.u32() >> 16)
	}
	return out
}
