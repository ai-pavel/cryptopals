// Challenge 50 — Hashing with CBC-MAC.
//
// With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
// We write the new script, then add one "glue" block that steers the chain back into the state
// the original script starts from, and append the original script after it.
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
)

const (
	original50 = "alert('MZA who was that?');\n"
	target50   = "296b8d7cb78a243dda4d0a61d33bbdd1"
	payload50  = "alert('Ayo, the Wu is back!');//"
)

var (
	key50 = []byte("YELLOW SUBMARINE")
	// LF, CR and the lead byte of U+2028/U+2029 would end the comment.
	lineBreakers50 = []byte{0x0A, 0x0D, 0xE2}
)

func cbcMac50(message []byte) []byte {
	ct := cbcEncrypt(key50, make([]byte, 16), pkcs7Pad(message, 16))
	return ct[len(ct)-16:]
}

func solve50() (string, M) {
	// The glue block lands inside a // comment, so it must not contain a line break.
	// Vary a counter in the comment until it does not.
	var prefix, glue []byte
	tries := 0
	for {
		prefix = fmt.Appendf(nil, "%s%016d", payload50, tries)    // exactly three blocks
		state := cbcEncrypt(key50, make([]byte, 16), prefix)[32:] // CBC state after the new script
		glue = xorRepeat(state, []byte(original50[:16]))
		tries++
		if !slices.ContainsFunc(glue, func(b byte) bool { return bytes.IndexByte(lineBreakers50, b) >= 0 }) {
			break
		}
	}
	forged := append(append(bytes.Clone(prefix), glue...), original50[16:]...)

	mac := hex.EncodeToString(cbcMac50(forged))
	return mac, M{
		"original":      original50,
		"original_mac":  hex.EncodeToString(cbcMac50([]byte(original50))),
		"target":        target50,
		"tries":         tries,
		"forged_blocks": hexBlocks(forged),
		"glue_block":    len(prefix) / 16,
		"forged_mac":    mac,
		"match":         mac == target50,
	}
}
