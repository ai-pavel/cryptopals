//! Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away.
use std::collections::HashSet;

use cryptopals::read_lines;
use serde_json::{json, Value};

/// 16-byte blocks, that is 32 hex characters each.
fn blocks(line: &str) -> Vec<&str> {
    (0..line.len()).step_by(32).map(|j| &line[j..line.len().min(j + 32)]).collect()
}

pub fn solve() -> (String, Value) {
    let lines = read_lines("data/8.txt");
    let mut per_line = Vec::new();
    let (mut win, mut win_repeats) = (0, 0);
    for (i, line) in lines.iter().enumerate() {
        let blocks = blocks(line);
        let repeats = blocks.len() - blocks.iter().collect::<HashSet<_>>().len();
        per_line.push(json!({"line": i + 1, "repeats": repeats}));
        if repeats > win_repeats {
            (win, win_repeats) = (i, repeats);
        }
    }
    let data = json!({
        "per_line": per_line,
        "winner": {"line": win + 1, "blocks": blocks(&lines[win])},
    });
    ((win + 1).to_string(), data)
}
