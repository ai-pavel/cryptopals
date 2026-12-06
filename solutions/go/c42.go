// Challenge 42 — Bleichenbacher's e=3 RSA Attack.
//
// A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
// that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
// take an ordinary cube root: no private key is involved.
package main

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"slices"
	"strconv"
)

const (
	message42 = "hi mom"
	size42    = 128 // bytes in a 1024-bit modulus
)

var asn1SHA1 = unhex("3021300906052b0e03021a05000414")

// cubed42 is signature^3 mod n as a full-size block.
func cubed42(n, signature *big.Int) []byte {
	return modpow(signature, three, n).FillBytes(make([]byte, size42))
}

// padded42 is the correct block: 00 01 FF ... FF 00 ASN.1 HASH, with the hash at the very end.
func padded42(message []byte) []byte {
	tail := slices.Concat([]byte{0}, asn1SHA1, sha1(message))
	return slices.Concat([]byte{0, 1}, bytes.Repeat([]byte{0xFF}, size42-2-len(tail)), tail)
}

func sloppyVerify(n *big.Int, message []byte, signature *big.Int) bool {
	block := cubed42(n, signature)
	if block[0] != 0 || block[1] != 1 {
		return false
	}
	i := 2
	for i < size42 && block[i] == 0xFF {
		i++
	}
	if i == 2 || i == size42 || block[i] != 0 {
		return false
	}
	return bytes.HasPrefix(block[i+1:], append(bytes.Clone(asn1SHA1), sha1(message)...)) // the bug: ignores what follows
}

func strictVerify(n *big.Int, message []byte, signature *big.Int) bool {
	return bytes.Equal(cubed42(n, signature), padded42(message))
}

func solve42() (string, M) {
	key := rsaKeygen(newRng(42), 512)
	n, message := key.n, []byte(message42)

	prefix := slices.Concat([]byte{0, 1, 0xFF, 0}, asn1SHA1, sha1(message))
	target := fromBytes(append(bytes.Clone(prefix), make([]byte, size42-len(prefix))...))
	forged := add(icbrt(target), one) // the next integer up: its cube keeps the prefix intact
	cube := new(big.Int).Exp(forged, three, nil)

	real := modpow(fromBytes(padded42(message)), key.d, n)
	accepted := sloppyVerify(n, message, forged)
	return strconv.FormatBool(accepted), M{
		"message":               message42,
		"digest":                hex.EncodeToString(sha1(message)),
		"prefix":                hex.EncodeToString(prefix),
		"forged":                hexnum(forged),
		"cubed":                 hex.EncodeToString(cube.FillBytes(make([]byte, size42))),
		"garbage_len":           size42 - len(prefix),
		"wraps_modulus":         cube.Cmp(n) >= 0,
		"sloppy_accepts_forged": accepted,
		"strict_accepts_forged": strictVerify(n, message, forged),
		"strict_accepts_real":   strictVerify(n, message, real),
	}
}
