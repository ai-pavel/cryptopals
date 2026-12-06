// Challenge 16 — CBC bitflipping attacks.
//
// In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
// Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
// (and scrambles plaintext block i-1, which we do not care about).
package main

import (
	"bytes"
	"strconv"
	"strings"
)

const (
	prefix16 = "comment1=cooking%20MCs;userdata="
	suffix16 = ";comment2=%20like%20a%20pound%20of%20bacon"
)

var (
	rng16       = newRng(16)
	key16, iv16 = rng16.bytes(16), rng16.bytes(16)
)

func encrypt16(userdata string) []byte {
	quoted := strings.NewReplacer(";", "%3B", "=", "%3D").Replace(userdata)
	return cbcEncrypt(key16, iv16, pkcs7Pad([]byte(prefix16+quoted+suffix16), 16))
}

func decrypt16(ct []byte) []byte {
	return mustUnpad(cbcDecrypt(key16, iv16, ct))
}

func isAdmin16(ct []byte) bool {
	return bytes.Contains(decrypt16(ct), []byte(";admin=true;"))
}

func solve16() (string, M) {
	// ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
	userdata := ":admin<true:"
	original := encrypt16(userdata)
	ct := bytes.Clone(original)
	before := decrypt16(original)

	// The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
	targetBlock := len(prefix16) / 16
	var steps []M
	for _, offset := range []int{0, 6, 11} {
		pos := (targetBlock-1)*16 + offset
		old := ct[pos]
		ct[pos] ^= 1
		now := decrypt16(ct)
		steps = append(steps, M{"block": targetBlock - 1, "offset": offset,
			"ct_before": old, "ct_after": ct[pos],
			"pt_before": before[targetBlock*16+offset],
			"pt_after":  now[targetBlock*16+offset],
			"cipher":    hexBlocks(ct),
			"plain":     hexBlocks(now)})
	}

	admin := isAdmin16(ct)
	return strconv.FormatBool(admin), M{
		"userdata":     userdata,
		"target_block": targetBlock,
		"cipher":       hexBlocks(original),
		"plain":        hexBlocks(before),
		"admin_before": isAdmin16(original),
		"steps":        steps,
		"admin_after":  admin,
	}
}
