//! Challenge 50 — Hashing with CBC-MAC.
//!
//! With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
//! We write the new script, then add one "glue" block that steers the chain back into the state
//! the original script starts from, and append the original script after it.
use cryptopals::{cbc_encrypt, hex_blocks, hex_encode, pkcs7_pad, xor};
use serde_json::{json, Value};

const KEY: &[u8] = b"YELLOW SUBMARINE";
const ORIGINAL: &str = "alert('MZA who was that?');\n";
const TARGET: &str = "296b8d7cb78a243dda4d0a61d33bbdd1";
const PAYLOAD: &str = "alert('Ayo, the Wu is back!');//";
/// LF, CR and the lead byte of U+2028/U+2029 would end the comment.
const LINE_BREAKERS: [u8; 3] = [0x0A, 0x0D, 0xE2];

/// The last block of a CBC encryption with a zero IV.
fn last_block(data: &[u8]) -> Vec<u8> {
    let encrypted = cbc_encrypt(KEY, &[0; 16], data);
    encrypted[encrypted.len() - 16..].to_vec()
}

fn cbc_mac(message: &[u8]) -> Vec<u8> {
    last_block(&pkcs7_pad(message, 16))
}

pub fn solve() -> (String, Value) {
    let (head, tail) = ORIGINAL.as_bytes().split_at(16);

    // The glue block lands inside a // comment, so it must not contain a line break.
    // Vary a counter in the comment until it does not.
    let (tries, prefix, glue) = (0u64..)
        .find_map(|tries| {
            let prefix = format!("{PAYLOAD}{tries:016}").into_bytes(); // exactly three blocks
            let glue = xor(&last_block(&prefix), head); // CBC state after the new script, XOR the old start
            let clean = !glue.iter().any(|b| LINE_BREAKERS.contains(b));
            clean.then_some((tries + 1, prefix, glue))
        })
        .unwrap();
    let forged = [&prefix, &glue, tail].concat();

    let mac = hex_encode(&cbc_mac(&forged));
    let data = json!({
        "original": ORIGINAL,
        "original_mac": hex_encode(&cbc_mac(ORIGINAL.as_bytes())),
        "target": TARGET,
        "tries": tries,
        "forged_blocks": hex_blocks(&forged),
        "glue_block": prefix.len() / 16,
        "forged_mac": mac,
        "match": mac == TARGET,
    });
    (mac, data)
}
