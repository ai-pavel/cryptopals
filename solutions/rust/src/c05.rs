//! Challenge 5 — Implement repeating-key XOR.
use cryptopals::{hex_encode, xor_repeat};
use serde_json::{json, Value};

const PLAINTEXT: &str = "Burning 'em, if you ain't quick and nimble\n\
                         I go crazy when I hear a cymbal";
const KEY: &str = "ICE";

pub fn solve() -> (String, Value) {
    let ct = hex_encode(&xor_repeat(PLAINTEXT.as_bytes(), KEY.as_bytes()));
    let data = json!({"plaintext": PLAINTEXT, "key": KEY, "ciphertext": ct});
    (ct, data)
}
