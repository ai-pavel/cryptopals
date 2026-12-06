//! Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand).
use cryptopals::hex_decode;
use serde_json::{json, Value};

const INPUT: &str = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f\
                     6e6f7573206d757368726f6f6d";
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut buf = [0u8; 3];
        buf[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]); // 24 bits
        for (j, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if j <= chunk.len() {
                out.push(ALPHABET[(n >> shift) as usize & 63] as char);
            } else {
                out.push('='); // padding
            }
        }
    }
    out
}

pub fn solve() -> (String, Value) {
    let raw = hex_decode(INPUT);
    let b64 = base64_encode(&raw);
    let data = json!({"input_hex": INPUT, "base64": b64});
    (b64, data)
}
