// Challenge 14 — Byte-at-a-time ECB decryption (Harder).
//
// Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
// We first find how many bytes align our input to a block boundary, then attack as before.
package main

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
)

const block14 = 16

func makeOracle14() (oracle func([]byte) []byte, prefixLen int) {
	rng := newRng(14)
	key := rng.bytes(16)
	prefix := rng.bytes(rng.randint(5, 40))
	return func(data []byte) []byte {
		return ecbEncrypt(key, pkcs7Pad(slices.Concat(prefix, data, secret12), 16))
	}, len(prefix)
}

// firstDouble is the index of the first block that equals the next one, or -1.
func firstDouble(ct []byte) int {
	bs := blocks(ct)
	for j := 0; j < len(bs)-1; j++ {
		if bytes.Equal(bs[j], bs[j+1]) {
			return j
		}
	}
	return -1
}

func solve14() (string, M) {
	oracle, truePrefixLen := makeOracle14()

	// 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
	//    The extra bytes beyond 32 are exactly what completes the prefix's last block.
	var probe []M
	n, start := 2*block14, -1
	for ; ; n++ {
		start = firstDouble(oracle(fill(n)))
		probe = append(probe, M{"n": n, "double": start})
		if start >= 0 || n == 3*block14-1 {
			break
		}
	}
	align := n - 2*block14 // bytes needed to finish the prefix's last block
	prefixLen := start*block14 - align

	// 2. Secret length, as in challenge 12 but behind the aligned prefix.
	base := len(oracle(fill(align)))
	k := 1
	for len(oracle(fill(align+k))) == base {
		k++
	}
	secretLen := base - start*block14 - k

	// 3. The challenge 12 attack, with every block index shifted by start.
	var recovered []byte
	var steps []M
	for i := 0; i < secretLen; i++ {
		pad := block14 - 1 - i%block14
		known := append(fill(pad), recovered...)
		tail := known[len(known)-(block14-1):]
		out := blocks(oracle(slices.Concat(fill(align), dictionary(tail), fill(pad))))[start:]
		target := out[256+i/block14]
		b := indexOf(out, target)
		recovered = append(recovered, byte(b))
		steps = append(steps, M{"i": i, "pad": pad, "block": i / block14,
			"tail": hex.EncodeToString(tail), "target": hex.EncodeToString(target), "byte": b})
	}

	text := string(recovered)
	firstLine, _, _ := strings.Cut(text, "\n")
	return firstLine, M{
		"probe":              probe,
		"align":              align,
		"start_block":        start,
		"prefix_len":         prefixLen,
		"prefix_len_correct": prefixLen == truePrefixLen,
		"secret_len":         secretLen,
		"steps":              steps,
		"recovered":          text,
	}
}
