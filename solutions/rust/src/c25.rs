//! Challenge 25 — Break "random access read/write" AES CTR.
//!
//! An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
//! ciphertext makes it return the keystream itself.
use std::fs;

use cryptopals::{base64_decode, ctr, ecb_decrypt, hex_encode, pkcs7_unpad, xor, Rng};
use serde_json::{json, Value};

const NONCE: u64 = 0;

/// The exposed API: replace plaintext bytes at offset and return the new ciphertext.
fn edit(key: &[u8], ct: &[u8], offset: usize, new_text: &[u8]) -> Vec<u8> {
    let mut plain = ctr(key, NONCE, ct);
    plain[offset..offset + new_text.len()].copy_from_slice(new_text);
    ctr(key, NONCE, &plain)
}

pub fn solve() -> (String, Value) {
    let key = Rng::new(25).bytes(16); // known to the edit API only
    let file = fs::read_to_string("data/25.txt").expect("data/25.txt");
    let padded = ecb_decrypt(b"YELLOW SUBMARINE", &base64_decode(&file));
    let secret = pkcs7_unpad(&padded).expect("bad padding");
    let ct = ctr(&key, NONCE, secret);

    let keystream = edit(&key, &ct, 0, &vec![0; ct.len()]); // zeros XOR keystream = keystream
    let recovered = xor(&ct, &keystream);

    let text = String::from_utf8(recovered.clone()).expect("plaintext is not UTF-8");
    let data = json!({
        "length": ct.len(),
        "ciphertext_head": hex_encode(&ct[..32]),
        "keystream_head": hex_encode(&keystream[..32]),
        "plaintext_head": hex_encode(&recovered[..32]),
        "edits": 1,
        "plaintext": text,
        "correct": recovered == secret,
    });
    (text.split('\n').next().unwrap_or_default().to_string(), data)
}
