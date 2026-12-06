//! Challenge 20 — Break fixed-nonce CTR statistically.
//!
//! Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
//! key is the keystream, and now every column has a sample from every line.
use cryptopals::{best_column_key, ctr, hex_encode, latin1, read_base64_lines, xor, Rng};
use serde_json::{json, Value};

pub fn solve() -> (String, Value) {
    let key = Rng::new(20).bytes(16);
    let plaintexts = read_base64_lines("data/20.txt");
    let ciphertexts: Vec<Vec<u8>> = plaintexts.iter().map(|p| ctr(&key, 0, p)).collect();

    let width = ciphertexts.iter().map(Vec::len).min().unwrap_or(0);
    let true_keystream = ctr(&key, 0, &vec![0; width]); // known only for scoring the result
    let (mut keystream, mut columns) = (Vec::new(), Vec::new());
    for col in 0..width {
        let column: Vec<u8> = ciphertexts.iter().map(|c| c[col]).collect();
        let k = best_column_key(&column, col == 0);
        keystream.push(k);
        columns.push(json!({"col": col, "key": k, "correct": k == true_keystream[col]}));
    }

    // xor() stops at the shorter input, so every line is cut to the keystream length.
    let recovered: Vec<Vec<u8>> = ciphertexts.iter().map(|c| xor(c, &keystream)).collect();
    let data = json!({
        "lines": ciphertexts.len(),
        "width": width,
        "longest": ciphertexts.iter().map(Vec::len).max().unwrap_or(0),
        "columns": columns,
        "recovered": recovered.iter().map(|r| hex_encode(r)).collect::<Vec<_>>(),
        "correct_columns": columns.iter().filter(|c| c["correct"] == true).count(),
    });
    (latin1(&recovered[0]), data)
}
