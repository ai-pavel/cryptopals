// Challenge 26 — CTR bitflipping.
//
// In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
// plaintext bit — and, unlike CBC, nothing else is damaged.
package main

import (
	"bytes"
	"encoding/hex"
	"strconv"
	"strings"
)

const (
	prefix26 = "comment1=cooking%20MCs;userdata="
	suffix26 = ";comment2=%20like%20a%20pound%20of%20bacon"
	nonce26  = 0
)

var key26 = newRng(26).bytes(16)

func encrypt26(userdata string) []byte {
	quoted := strings.NewReplacer(";", "%3B", "=", "%3D").Replace(userdata)
	return ctr(key26, nonce26, []byte(prefix26+quoted+suffix26))
}

func decrypt26(ct []byte) []byte {
	return ctr(key26, nonce26, ct)
}

func isAdmin26(ct []byte) bool {
	return bytes.Contains(decrypt26(ct), []byte(";admin=true;"))
}

func solve26() (string, M) {
	userdata := ":admin<true:" // one bit away from ";admin=true;" and not quoted
	original := encrypt26(userdata)
	ct := bytes.Clone(original)

	var steps []M
	for _, offset := range []int{0, 6, 11} {
		pos := len(prefix26) + offset // our data sits right after the known prefix
		old := ct[pos]
		ct[pos] ^= 1
		steps = append(steps, M{"pos": pos, "offset": offset, "ct_before": old, "ct_after": ct[pos],
			"pt_before": decrypt26(original)[pos], "pt_after": decrypt26(ct)[pos],
			"plain": hex.EncodeToString(decrypt26(ct))})
	}

	admin := isAdmin26(ct)
	return strconv.FormatBool(admin), M{
		"userdata":     userdata,
		"start":        len(prefix26),
		"cipher":       hex.EncodeToString(original),
		"plain":        hex.EncodeToString(decrypt26(original)),
		"admin_before": isAdmin26(original),
		"steps":        steps,
		"cipher_after": hex.EncodeToString(ct),
		"admin_after":  admin,
	}
}
