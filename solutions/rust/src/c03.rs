//! Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text.
use cryptopals::{hex_decode, hex_encode, score, xor_single};
use serde_json::{json, Value};

const INPUT: &str = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736";

pub fn solve() -> (String, Value) {
    let ct = hex_decode(INPUT);
    let mut candidates = Vec::new();
    let (mut best, mut best_score) = (0u8, i64::MIN);
    for key in 0..=255 {
        let text = xor_single(&ct, key);
        let sc = score(&text);
        candidates.push(json!({"key": key, "score": sc, "text_hex": hex_encode(&text)}));
        if sc > best_score {
            (best, best_score) = (key, sc);
        }
    }
    let plaintext = String::from_utf8(xor_single(&ct, best)).expect("plaintext is not UTF-8");
    let data = json!({
        "ciphertext": INPUT,
        "candidates": candidates,
        "best_key": best,
        "plaintext": plaintext,
    });
    (plaintext, data)
}
