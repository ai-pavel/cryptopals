//! Challenge 4 — Detect single-character XOR: find the one encrypted line.
use cryptopals::{best_single, hex_decode, read_lines, xor_single};
use serde_json::{json, Value};

pub fn solve() -> (String, Value) {
    let lines = read_lines("data/4.txt");
    let mut per_line = Vec::new();
    let (mut win, mut win_key, mut win_score) = (0, 0, i64::MIN);
    for (i, line) in lines.iter().enumerate() {
        let (key, sc) = best_single(&hex_decode(line));
        per_line.push(json!({"line": i + 1, "key": key, "score": sc}));
        if sc > win_score {
            (win, win_key, win_score) = (i, key, sc);
        }
    }
    let plaintext = String::from_utf8(xor_single(&hex_decode(&lines[win]), win_key))
        .expect("plaintext is not UTF-8");
    let data = json!({
        "per_line": per_line,
        "winner": {"line": win + 1, "key": win_key, "ciphertext": lines[win],
                   "plaintext": plaintext},
    });
    (plaintext, data)
}
