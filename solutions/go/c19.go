// Challenge 19 — Break fixed-nonce CTR mode using substitutions.
//
// Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
// keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
// Columns that only a few long lines reach have too little data — that is where guessing by hand
// would have to take over.
package main

import "bytes"

// attack19 returns the guessed keystream and one trace entry per column.
func attack19(ciphertexts [][]byte, trueKeystream []byte) (keystream []byte, columns []M) {
	for col := range trueKeystream { // as wide as the longest ciphertext
		var column []byte
		for _, c := range ciphertexts {
			if len(c) > col {
				column = append(column, c[col])
			}
		}
		k := bestColumnKey(column, col == 0)
		keystream = append(keystream, k)
		columns = append(columns, M{"col": col, "samples": len(column), "key": k,
			"correct": k == trueKeystream[col]})
	}
	return
}

// encryptAll encrypts every line with the same key and nonce; longest is the longest line length.
func encryptAll(key []byte, plaintexts [][]byte) (ciphertexts [][]byte, longest int) {
	for _, p := range plaintexts {
		ciphertexts = append(ciphertexts, ctr(key, 0, p))
		longest = max(longest, len(p))
	}
	return
}

// xorAll XORs every ciphertext with the keystream, up to the shorter of the two.
func xorAll(ciphertexts [][]byte, keystream []byte) [][]byte {
	out := make([][]byte, len(ciphertexts))
	for i, c := range ciphertexts {
		out[i] = xorRepeat(c[:min(len(c), len(keystream))], keystream)
	}
	return out
}

// countCorrect is the number of columns whose guessed key is the true one.
func countCorrect(columns []M) int {
	total := 0
	for _, c := range columns {
		if c["correct"].(bool) {
			total++
		}
	}
	return total
}

func solve19() (string, M) {
	key := newRng(19).bytes(16)
	plaintexts := readBase64Lines("data/19.txt")
	ciphertexts, longest := encryptAll(key, plaintexts)
	trueKeystream := ctr(key, 0, make([]byte, longest)) // known only for scoring the result

	keystream, columns := attack19(ciphertexts, trueKeystream)
	recovered := xorAll(ciphertexts, keystream)
	exact := 0
	for i, r := range recovered {
		if bytes.Equal(r, plaintexts[i]) {
			exact++
		}
	}
	return latin1(recovered[0]), M{
		"ciphertexts":     hexAll(ciphertexts),
		"columns":         columns,
		"recovered":       hexAll(recovered),
		"correct_columns": countCorrect(columns),
		"exact_lines":     exact,
	}
}
