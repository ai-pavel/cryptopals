//! Challenge 10 — Implement CBC mode on top of the single-block AES primitive.
use std::fs;

use cryptopals::{
    aes_key, base64_decode, blocks, cbc_encrypt, decrypt_block, hex_encode, pkcs7_unpad, xor,
};
use serde_json::{json, Value};

const KEY: &str = "YELLOW SUBMARINE";
const IV: [u8; 16] = [0; 16];

pub fn solve() -> (String, Value) {
    let ct = base64_decode(&fs::read_to_string("data/10.txt").expect("data/10.txt"));

    let cipher = aes_key(KEY.as_bytes());
    let (mut steps, mut padded) = (Vec::new(), Vec::new());
    let mut prev: &[u8] = &IV;
    for block in blocks(&ct) {
        let dec = decrypt_block(&cipher, block); // AES^-1 of the ciphertext block
        let pt = xor(&dec, prev); // XOR with the previous ciphertext block
        steps.push(json!({
            "ct": hex_encode(block), "dec": hex_encode(&dec),
            "prev": hex_encode(prev), "pt": hex_encode(&pt),
        }));
        padded.extend(pt);
        prev = block;
    }
    let plaintext = String::from_utf8(pkcs7_unpad(&padded).expect("bad padding").to_vec())
        .expect("plaintext is not UTF-8");

    let first_line = plaintext.split('\n').next().unwrap_or_default().to_string();
    let data = json!({
        "key": KEY,
        "iv": hex_encode(&IV),
        "steps": steps,
        "plaintext": plaintext,
        "roundtrip": cbc_encrypt(KEY.as_bytes(), &IV, &padded) == ct, // encrypting again gives the file back
    });
    (first_line, data)
}
