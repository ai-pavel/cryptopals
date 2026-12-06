//! Challenge 47 — Bleichenbacher's PKCS 1.5 Padding Oracle (Simple Case).
//!
//! The server reveals whether a decrypted block starts with 00 02. Multiplying the ciphertext by
//! chosen numbers and watching that one bit narrows the plaintext down to a single value.
use cryptopals::bb98_run;
use serde_json::Value;

pub fn solve() -> (String, Value) {
    bb98_run(4743, 128, b"kick it, CC")
}
