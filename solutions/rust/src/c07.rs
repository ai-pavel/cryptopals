//! Challenge 7 — AES in ECB mode: every block is decrypted independently.
use std::fs;

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, KeyInit};
use aes::Aes128;
use cryptopals::{base64_decode, hex_encode};
use serde_json::{json, Value};

const KEY: &str = "YELLOW SUBMARINE";

/// The ECB mode is ours: the `aes` crate only provides the single-block transform.
fn ecb_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut out = data.to_vec();
    for block in out.chunks_exact_mut(16) {
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
    }
    out
}

pub fn solve() -> (String, Value) {
    let ct = base64_decode(&fs::read_to_string("data/7.txt").expect("data/7.txt"));
    let padded = ecb_decrypt(KEY.as_bytes(), &ct);
    let pad = *padded.last().expect("empty ciphertext") as usize; // strip PKCS#7
    let plaintext = String::from_utf8(padded[..padded.len() - pad].to_vec())
        .expect("plaintext is not UTF-8");
    let blocks: Vec<Value> = ct
        .chunks(16)
        .zip(padded.chunks(16))
        .map(|(c, p)| json!({"ciphertext": hex_encode(c), "plaintext": hex_encode(p)}))
        .collect();
    let first_line = plaintext.split('\n').next().unwrap_or_default().to_string();
    (first_line, json!({"key": KEY, "blocks": blocks, "plaintext": plaintext}))
}
