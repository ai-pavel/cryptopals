//! Challenge 19 — Break fixed-nonce CTR mode using substitutions.
//!
//! Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
//! keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
//! Columns that only a few long lines reach have too little data — that is where guessing by hand
//! would have to take over.
use cryptopals::{best_column_key, ctr, hex_encode, latin1, read_base64_lines, xor, Rng};
use serde_json::{json, Value};

/// Returns the guessed keystream and one trace entry per column.
fn attack(ciphertexts: &[Vec<u8>], true_keystream: &[u8]) -> (Vec<u8>, Vec<Value>) {
    let width = ciphertexts.iter().map(Vec::len).max().unwrap_or(0);
    let (mut keystream, mut columns) = (Vec::new(), Vec::new());
    for col in 0..width {
        let column: Vec<u8> = ciphertexts.iter().filter_map(|c| c.get(col).copied()).collect();
        let k = best_column_key(&column, col == 0);
        keystream.push(k);
        columns.push(json!({
            "col": col, "samples": column.len(), "key": k, "correct": k == true_keystream[col],
        }));
    }
    (keystream, columns)
}

pub fn solve() -> (String, Value) {
    let key = Rng::new(19).bytes(16);
    let plaintexts = read_base64_lines("data/19.txt");
    let ciphertexts: Vec<Vec<u8>> = plaintexts.iter().map(|p| ctr(&key, 0, p)).collect();
    let longest = plaintexts.iter().map(Vec::len).max().unwrap_or(0);
    let true_keystream = ctr(&key, 0, &vec![0; longest]); // known only for scoring the result

    let (keystream, columns) = attack(&ciphertexts, &true_keystream);
    let recovered: Vec<Vec<u8>> = ciphertexts.iter().map(|c| xor(c, &keystream)).collect();
    let data = json!({
        "ciphertexts": ciphertexts.iter().map(|c| hex_encode(c)).collect::<Vec<_>>(),
        "columns": columns,
        "recovered": recovered.iter().map(|r| hex_encode(r)).collect::<Vec<_>>(),
        "correct_columns": columns.iter().filter(|c| c["correct"] == true).count(),
        "exact_lines": recovered.iter().zip(&plaintexts).filter(|(r, p)| r == p).count(),
    });
    (latin1(&recovered[0]), data)
}
