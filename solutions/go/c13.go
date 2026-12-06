// Challenge 13 — ECB cut-and-paste.
//
// ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
// We build a block that decrypts to "admin" + padding and paste it after "...&role=".
package main

import (
	"encoding/hex"
	"slices"
	"strings"
)

var key13 = newRng(13).bytes(16)

func parseKV(text string) map[string]string {
	out := map[string]string{}
	for _, pair := range strings.Split(text, "&") {
		k, v, _ := strings.Cut(pair, "=")
		out[k] = v
	}
	return out
}

func profileFor(email string) string {
	email = strings.NewReplacer("&", "", "=", "").Replace(email) // eat the metacharacters
	return "email=" + email + "&uid=10&role=user"
}

func oracle13(email string) []byte {
	return ecbEncrypt(key13, pkcs7Pad([]byte(profileFor(email)), 16))
}

// step13 is one oracle call. "plain" is what happens inside the oracle; the attacker only sees the ciphertext.
func step13(title, email string, take []int) ([]byte, M) {
	ct := oracle13(email)
	return ct, M{"title": title, "email_hex": hex.EncodeToString([]byte(email)),
		"plain":  hexBlocks(pkcs7Pad([]byte(profileFor(email)), 16)),
		"cipher": hexBlocks(ct), "take": take}
}

func solve13() (string, M) {
	// "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
	emailA := "foo12@bar.com"
	// 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
	emailB := strings.Repeat("A", 10) + string(pkcs7Pad([]byte("admin"), 16))

	ctA, a := step13("prefix", emailA, []int{0, 1})
	ctB, b := step13("admin", emailB, []int{1})
	forged := slices.Concat(ctA[:32], ctB[16:32])

	decrypted := string(mustUnpad(ecbDecrypt(key13, forged)))
	profile := parseKV(decrypted)
	return profile["role"], M{
		"steps":     []M{a, b},
		"forged":    hexBlocks(forged),
		"decrypted": decrypted,
		"profile":   profile,
	}
}
