//! Challenge 2 — Fixed XOR.
use cryptopals::{hex_decode, hex_encode};
use serde_json::{json, Value};

const A: &str = "1c0111001f010100061a024b53535009181c";
const B: &str = "686974207468652062756c6c277320657965";

pub fn solve() -> (String, Value) {
    let (a, b) = (hex_decode(A), hex_decode(B));
    let out: Vec<u8> = a.iter().zip(&b).map(|(x, y)| x ^ y).collect();
    let out = hex_encode(&out);
    let data = json!({"a": A, "b": B, "out": out});
    (out, data)
}
