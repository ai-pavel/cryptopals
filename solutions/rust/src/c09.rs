//! Challenge 9 — Implement PKCS#7 padding.
use cryptopals::{hex_encode, pkcs7_pad};
use serde_json::{json, Value};

const MESSAGE: &str = "YELLOW SUBMARINE";

pub fn solve() -> (String, Value) {
    let message = MESSAGE.as_bytes();
    let padded = hex_encode(&pkcs7_pad(message, 20));
    // For the player: the same message cut to every length, padded to 16-byte blocks.
    let steps: Vec<Value> = (0..=message.len())
        .map(|n| {
            let out = pkcs7_pad(&message[..n], 16);
            json!({"len": n, "pad": out.len() - n, "padded": hex_encode(&out)})
        })
        .collect();
    let data = json!({"message": MESSAGE, "block_size": 20, "padded": padded, "steps": steps});
    (padded, data)
}
