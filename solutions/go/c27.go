// Challenge 27 — Recover the key from CBC with IV=Key.
//
// If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
// P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
package main

import (
	"bytes"
	"encoding/hex"
	"slices"
)

const message27 = "comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon"

var key27 = newRng(27).bytes(16)

// NotASCII is the receiver's error; it carries the decrypted bytes, as real systems often do.
type NotASCII struct{ plain []byte }

func (e *NotASCII) Error() string { return "message is not ASCII" }

func receive27(ct []byte) error {
	plain := cbcDecrypt(key27, key27, ct) // the bug: the key doubles as the IV
	if slices.ContainsFunc(plain, func(b byte) bool { return b > 127 }) {
		return &NotASCII{plain}
	}
	return nil
}

func solve27() (string, M) {
	ct := cbcEncrypt(key27, key27, pkcs7Pad([]byte(message27), 16))
	c := blocks(ct)
	forged := slices.Concat(c[0], make([]byte, 16), c[0], bytes.Join(c[3:], nil))

	var leaked []byte
	if e, ok := receive27(forged).(*NotASCII); ok {
		leaked = e.plain
	}
	p := blocks(leaked)
	key := xorRepeat(p[0], p[2])

	return hex.EncodeToString(key), M{
		"cipher":             hexAll(c),
		"forged":             hexBlocks(forged),
		"error_plain":        hexAll(p),
		"key":                hex.EncodeToString(key),
		"correct":            bytes.Equal(key, key27),
		"decrypted_with_key": latin1(cbcDecrypt(key, key, ct)[:len(message27)]),
	}
}
