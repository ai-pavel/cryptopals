//! Challenge 6 — Break repeating-key XOR (Vigenère).
//!
//! 1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
//! 2. Each column is a single-byte XOR and is broken as in challenge 3.
use std::fs;

use cryptopals::{base64_decode, best_single, hamming, hex_encode, xor_repeat};
use serde_json::{json, Value};

/// Average Hamming distance per byte, multiplied by 1000 (an integer).
fn keysize_distance(ct: &[u8], size: usize) -> usize {
    let blocks: Vec<&[u8]> = ct.chunks_exact(size).collect();
    let total: u32 = blocks.windows(2).map(|pair| hamming(pair[0], pair[1])).sum();
    total as usize * 1000 / ((blocks.len() - 1) * size)
}

pub fn solve() -> (String, Value) {
    let ct = base64_decode(&fs::read_to_string("data/6.txt").expect("data/6.txt"));

    let distances: Vec<(usize, usize)> =
        (2..=40).map(|size| (keysize_distance(&ct, size), size)).collect();
    let size = distances.iter().min().expect("no key sizes").1; // on a tie the smaller size wins
    let keysizes: Vec<Value> =
        distances.iter().map(|&(d, s)| json!({"size": s, "distance": d})).collect();

    let mut key = Vec::new();
    let mut key_bytes = Vec::new();
    for pos in 0..size {
        let column: Vec<u8> = ct.iter().skip(pos).step_by(size).copied().collect();
        let (k, sc) = best_single(&column);
        key.push(k);
        key_bytes.push(json!({"pos": pos, "key": k, "score": sc}));
    }
    let plaintext = String::from_utf8(xor_repeat(&ct, &key)).expect("plaintext is not UTF-8");
    let key = String::from_utf8(key).expect("key is not UTF-8");

    let data = json!({
        "hamming_test": hamming(b"this is a test", b"wokka wokka!!!"),
        "ciphertext": hex_encode(&ct),
        "keysizes": keysizes,
        "keysize": size,
        "key_bytes": key_bytes,
        "key": key,
        "plaintext": plaintext,
    });
    (key, data)
}
