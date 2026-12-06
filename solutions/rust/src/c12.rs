//! Challenge 12 — Byte-at-a-time ECB decryption (Simple).
//!
//! The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
//! byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
use cryptopals::{base64_decode, blocks, count_repeats, ecb_encrypt, hex_encode, pkcs7_pad, Rng};
use serde_json::{json, Value};

const SECRET: &str = "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg\
                      aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq\
                      dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg\
                      YnkK";

pub fn secret() -> Vec<u8> {
    base64_decode(SECRET)
}

fn make_oracle() -> impl Fn(&[u8]) -> Vec<u8> {
    let key = Rng::new(12).bytes(16);
    let secret = secret();
    move |data| ecb_encrypt(&key, &pkcs7_pad(&[data, &secret].concat(), 16))
}

pub fn solve() -> (String, Value) {
    let oracle = make_oracle();

    // 1. Block size and secret length: grow the input until the ciphertext gets longer.
    let base = oracle(b"").len();
    let mut probe = vec![json!({"n": 0, "len": base})];
    let (mut n, mut len) = (0, base);
    while len == base {
        n += 1;
        len = oracle(&vec![b'A'; n]).len();
        probe.push(json!({"n": n, "len": len}));
    }
    let block_size = len - base;
    let secret_len = base - n;

    // 2. Confirm ECB: identical input blocks must give identical output blocks.
    let is_ecb = count_repeats(&oracle(&vec![b'A'; 3 * block_size])) > 0;

    // 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
    //    followed by the padding that puts the unknown byte at the end of a block.
    let mut recovered: Vec<u8> = Vec::new();
    let mut steps = Vec::new();
    for i in 0..secret_len {
        let pad = block_size - 1 - i % block_size;
        let known = [&vec![b'A'; pad], &recovered[..]].concat();
        let tail = &known[known.len() - (block_size - 1)..]; // the 15 known bytes before the unknown one
        let mut query = Vec::new();
        for c in 0..=255 {
            query.extend_from_slice(tail);
            query.push(c);
        }
        query.extend_from_slice(&known[..pad]);
        let ct = oracle(&query);
        let out = blocks(&ct);
        let target = out[256 + i / block_size];
        // Which candidate block equals the target block.
        let byte = out.iter().position(|&b| b == target).expect("target block exists") as u8;
        recovered.push(byte);
        steps.push(json!({
            "i": i, "pad": pad, "block": i / block_size,
            "tail": hex_encode(tail), "target": hex_encode(target), "byte": byte,
        }));
    }

    let text = String::from_utf8(recovered).expect("secret is not UTF-8");
    let first_line = text.split('\n').next().unwrap_or_default().to_string();
    let data = json!({
        "probe": probe,
        "block_size": block_size,
        "secret_len": secret_len,
        "is_ecb": is_ecb,
        "steps": steps,
        "recovered": text,
    });
    (first_line, data)
}
