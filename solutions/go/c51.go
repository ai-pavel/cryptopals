// Challenge 51 — Compression Ratio Side-Channel Attacks.
//
// The request is compressed before it is encrypted, and encryption does not hide length. If our
// injected text repeats part of the secret cookie, the request compresses better and gets shorter.
// Guessing the cookie one character at a time and watching the length reveals it.
package main

import (
	"fmt"
	"slices"
)

const (
	sessionID51 = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE="
	alphabet51  = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	probe51     = '~' // a character that cannot be the next cookie character: the size of a wrong guess
	maxLen51    = 64
)

// Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
// bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
var shifters51 = func() []byte {
	out := make([]byte, 128)
	for i := range out {
		if i < 112 {
			out[i] = byte(144 + i*37%112)
		} else {
			out[i] = byte(144 + ((i-112)*41+3)%112)
		}
	}
	return out
}()

// request51 builds the request; the payload is raw bytes (Latin-1 text).
func request51(payload []byte) []byte {
	return fmt.Appendf(nil, "POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=%s\r\n"+
		"Content-Length: %d\r\n\r\n%s", sessionID51, len(payload), payload)
}

// makeOracle51 returns the compression oracle and its call counter.
func makeOracle51(rng *Rng, mode string) (oracle func(payload []byte) int, calls *int) {
	calls = new(int)
	return func(payload []byte) int {
		*calls++
		packed := deflate(request51(payload))
		key := rng.bytes(16) // a fresh key and IV for every request
		if mode == "stream" {
			return len(ctr(key, 0, packed))
		}
		return len(cbcEncrypt(key, rng.bytes(16), pkcs7Pad(packed, 16)))
	}, calls
}

// recover51 recovers the cookie one character at a time; returns it with one trace entry per character.
func recover51(oracle func([]byte) int) (string, []M) {
	known, steps := "", []M{}
	for len(known) < maxLen51 {
		base := []byte("sessionid=" + known)
		var winner byte
		var shift, low, wrong int
		previous := -1
		for shift = 0; shift < len(shifters51); shift++ {
			pad := shifters51[:shift]
			wrong = oracle(slices.Concat(pad, base, []byte{probe51}))
			crossed := wrong > previous
			previous = wrong
			if !crossed {
				continue // a wrong guess still fits in the same number of blocks: no signal here
			}
			// A wrong guess has just spilled into a new byte or block; the right one may still fit.
			best, count := 0, 0
			for i := range len(alphabet51) {
				size := oracle(slices.Concat(pad, base, []byte{alphabet51[i]}))
				if i == 0 || size < low {
					low, best, count = size, i, 1
				} else if size == low {
					count++
				}
			}
			if low < wrong && count == 1 {
				winner = alphabet51[best]
				break
			}
		}
		if winner == 0 {
			break // nothing stands out: the cookie has ended
		}
		known += string(winner)
		steps = append(steps, M{"pos": len(known) - 1, "char": string(winner), "shift": shift, "size": low, "wrong_size": wrong})
		if winner == '=' && len(known)%4 == 0 { // base64 padding marks the end
			break
		}
	}
	return known, steps
}

func solve51() (string, M) {
	rng := newRng(51)
	results := M{}
	var recovered string
	for _, mode := range []string{"stream", "cbc"} {
		oracle, calls := makeOracle51(rng, mode)
		found, steps := recover51(oracle)
		results[mode] = M{"recovered": found, "correct": found == sessionID51, "queries": *calls, "steps": steps}
		if mode == "stream" {
			recovered = found
		}
	}

	return recovered, M{
		"request_len":    len(request51(nil)),
		"compressed_len": len(deflate(request51(nil))),
		"alphabet":       len(alphabet51),
		"stream":         results["stream"],
		"cbc":            results["cbc"],
	}
}
