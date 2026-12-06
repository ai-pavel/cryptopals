// Challenge 17 — The CBC padding oracle.
//
// The server only says whether the padding of a decrypted message is valid. That single bit is
// enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
package main

import "encoding/hex"

var (
	rng17 = newRng(17)
	key17 = rng17.bytes(16)
)

func encryptOne17() (iv, ct []byte, pick int) {
	lines := readBase64Lines("data/17.txt")
	pick = rng17.randint(0, len(lines)-1)
	iv = rng17.bytes(16)
	return iv, cbcEncrypt(key17, iv, pkcs7Pad(lines[pick], 16)), pick
}

// paddingOK is the oracle: everything the attacker ever learns.
func paddingOK(iv, ct []byte) bool {
	_, err := pkcs7Unpad(cbcDecrypt(key17, iv, ct), 16)
	return err == nil
}

// findByte17 searches byte pos of the forged previous block until the padding of target is valid.
func findByte17(forged, target []byte, pos int) (guess, tries int) {
	for guess = 0; guess < 256; guess++ {
		forged[pos] = byte(guess)
		tries++
		if !paddingOK(forged, target) {
			continue
		}
		if pos == 15 {
			// "...02 02" would also pass. Changing byte 14 breaks that but keeps "...01".
			forged[14] ^= 0xFF
			tries++
			stillOK := paddingOK(forged, target)
			forged[14] ^= 0xFF
			if !stillOK {
				continue
			}
		}
		return guess, tries
	}
	return 255, tries
}

func solve17() (string, M) {
	iv, ct, pick := encryptOne17()
	chain := append([][]byte{iv}, blocks(ct)...)
	var steps []M
	var padded []byte
	queries := 0

	for b := 1; b < len(chain); b++ {
		prev, target := chain[b-1], chain[b]
		inter := make([]byte, 16) // AES^-1(target): what the cipher outputs before the CBC XOR
		for pos := 15; pos >= 0; pos-- {
			pad := byte(16 - pos)
			// Bytes after pos are forced to decrypt to pad; byte pos is the one we search.
			forged := make([]byte, 16)
			for j := pos + 1; j < 16; j++ {
				forged[j] = inter[j] ^ pad
			}
			guess, tries := findByte17(forged, target, pos)
			queries += tries
			inter[pos] = byte(guess) ^ pad
			steps = append(steps, M{"block": b - 1, "pos": pos, "pad": pad, "guess": guess,
				"tries": tries, "inter": inter[pos], "prev": prev[pos], "byte": inter[pos] ^ prev[pos]})
		}
		padded = append(padded, xorRepeat(inter, prev)...)
	}

	text := string(mustUnpad(padded))
	return text, M{
		"picked":    pick,
		"iv":        hex.EncodeToString(iv),
		"blocks":    hexBlocks(ct),
		"steps":     steps,
		"queries":   queries,
		"padded":    hex.EncodeToString(padded),
		"plaintext": text,
	}
}
