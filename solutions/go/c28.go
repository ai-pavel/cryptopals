// Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message).
package main

import (
	"bytes"
	"encoding/hex"
	"slices"
	"strings"
)

const message28 = "transfer 100 coins to alice"

var key28 = newRng(28).bytes(16)

func mac28(message string) []byte {
	return sha1(slices.Concat(key28, []byte(message)))
}

func verify28(message string, tag []byte) bool {
	return bytes.Equal(mac28(message), tag)
}

func solve28() (string, M) {
	tag := mac28(message28)
	tampered := strings.ReplaceAll(message28, "100", "900")
	keyless := sha1([]byte(tampered))
	checks := []M{
		{"case": "original", "message": message28, "tag": hex.EncodeToString(tag),
			"valid": verify28(message28, tag)},
		{"case": "tampered_message", "message": tampered, "tag": hex.EncodeToString(tag),
			"valid": verify28(tampered, tag)},
		// Without the key the best an outsider can do is hash the message alone.
		{"case": "tag_without_key", "message": tampered, "tag": hex.EncodeToString(keyless),
			"valid": verify28(tampered, keyless)},
	}
	return hex.EncodeToString(tag), M{
		"test_vector": M{"input": "abc", "sha1": hex.EncodeToString(sha1([]byte("abc"))),
			"expected": "a9993e364706816aba3e25717850c26c9cd0d89d"},
		"key_len": len(key28),
		"checks":  checks,
	}
}
