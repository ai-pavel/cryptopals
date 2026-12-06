// Challenge 20 — Break fixed-nonce CTR statistically.
//
// Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
// key is the keystream, and now every column has a sample from every line.
package main

func solve20() (string, M) {
	key := newRng(20).bytes(16)
	ciphertexts, longest := encryptAll(key, readBase64Lines("data/20.txt"))

	width := longest
	for _, c := range ciphertexts {
		width = min(width, len(c))
	}
	trueKeystream := ctr(key, 0, make([]byte, width)) // known only for scoring the result
	var keystream []byte
	var columns []M
	for col := range width {
		column := make([]byte, len(ciphertexts))
		for i, c := range ciphertexts {
			column[i] = c[col]
		}
		k := bestColumnKey(column, col == 0)
		keystream = append(keystream, k)
		columns = append(columns, M{"col": col, "key": k, "correct": k == trueKeystream[col]})
	}

	recovered := xorAll(ciphertexts, keystream)
	return latin1(recovered[0]), M{
		"lines":           len(ciphertexts),
		"width":           width,
		"longest":         longest,
		"columns":         columns,
		"recovered":       hexAll(recovered),
		"correct_columns": countCorrect(columns),
	}
}
