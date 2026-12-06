//! Challenge 15 — PKCS#7 padding validation.
use cryptopals::{hex_encode, pkcs7_unpad};
use serde_json::{json, Value};

const CASES: [&[u8]; 7] = [
    b"ICE ICE BABY\x04\x04\x04\x04",
    b"ICE ICE BABY\x05\x05\x05\x05",
    b"ICE ICE BABY\x01\x02\x03\x04",
    // A whole block of padding is valid.
    b"YELLOW SUBMARINE\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10",
    b"ICE ICE BABY!!!\x01",
    b"ICE ICE BABY\x00\x00\x00\x00", // zero is never a valid padding byte
    b"ICE ICE BABY\x04\x04\x04",     // not a multiple of the block size
];

pub fn solve() -> (String, Value) {
    let steps: Vec<Value> = CASES
        .iter()
        .map(|case| {
            let (valid, reason, stripped) = match pkcs7_unpad(case) {
                Ok(stripped) => (true, "ok", String::from_utf8_lossy(stripped).into_owned()),
                Err(reason) => (false, reason, String::new()),
            };
            json!({"input": hex_encode(case), "valid": valid, "reason": reason, "stripped": stripped})
        })
        .collect();
    let answer = steps[0]["stripped"].as_str().unwrap_or_default().to_string();
    (answer, json!({"steps": steps}))
}
