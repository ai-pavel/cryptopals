// Challenge 6 — Break repeating-key XOR (Vigenère).
//
//  1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
//  2. Each column is a single-byte XOR and is broken as in challenge 3.
package main

import "encoding/hex"

// keysizeDistance is the average Hamming distance per byte, multiplied by 1000 (an integer).
func keysizeDistance(ct []byte, size int) int {
	blocks := len(ct) / size
	total := 0
	for i := 0; i < blocks-1; i++ {
		total += hamming(ct[i*size:(i+1)*size], ct[(i+1)*size:(i+2)*size])
	}
	return total * 1000 / ((blocks - 1) * size)
}

func solve06() (string, M) {
	ct := readBase64("data/6.txt")

	var keysizes []M
	size, minDist := 0, 0
	for s := 2; s <= 40; s++ {
		d := keysizeDistance(ct, s)
		keysizes = append(keysizes, M{"size": s, "distance": d})
		if size == 0 || d < minDist { // on a tie the smaller length wins
			size, minDist = s, d
		}
	}

	key := make([]byte, size)
	keyBytes := make([]M, size)
	for pos := range key {
		var column []byte
		for i := pos; i < len(ct); i += size {
			column = append(column, ct[i])
		}
		k, sc := bestSingle(column)
		key[pos] = byte(k)
		keyBytes[pos] = M{"pos": pos, "key": k, "score": sc}
	}
	plaintext := string(xorRepeat(ct, key))

	return string(key), M{
		"hamming_test": hamming([]byte("this is a test"), []byte("wokka wokka!!!")),
		"ciphertext":   hex.EncodeToString(ct),
		"keysizes":     keysizes,
		"keysize":      size,
		"key_bytes":    keyBytes,
		"key":          string(key),
		"plaintext":    plaintext,
	}
}
