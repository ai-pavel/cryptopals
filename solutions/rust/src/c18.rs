//! Challenge 18 — Implement CTR, the stream cipher mode.
use cryptopals::{aes_key, base64_decode, counter_block, ctr, encrypt_block, hex_encode, xor};
use serde_json::{json, Value};

const KEY: &str = "YELLOW SUBMARINE";
const CIPHERTEXT: &str = "L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==";

pub fn solve() -> (String, Value) {
    let ct = base64_decode(CIPHERTEXT);
    let cipher = aes_key(KEY.as_bytes());
    let (mut steps, mut plain) = (Vec::new(), Vec::new());
    for (i, block) in ct.chunks(16).enumerate() {
        let counter = counter_block(0, i as u64); // nonce || block number
        let stream = &encrypt_block(&cipher, &counter)[..block.len()];
        let pt = xor(block, stream);
        steps.push(json!({
            "counter": hex_encode(&counter), "keystream": hex_encode(stream),
            "ct": hex_encode(block), "pt": hex_encode(&pt),
        }));
        plain.extend(pt);
    }
    let text = String::from_utf8(plain).expect("plaintext is not UTF-8");
    let data = json!({
        "key": KEY,
        "nonce": 0,
        "steps": steps,
        "plaintext": text,
        "roundtrip": ctr(KEY.as_bytes(), 0, text.as_bytes()) == ct, // the library-style helper agrees
    });
    (text, data)
}
