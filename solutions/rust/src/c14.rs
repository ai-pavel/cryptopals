//! Challenge 14 — Byte-at-a-time ECB decryption (Harder).
//!
//! Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
//! We first find how many bytes align our input to a block boundary, then attack as before.
use cryptopals::{blocks, ecb_encrypt, hex_encode, pkcs7_pad, Rng};
use serde_json::{json, Value};

use crate::c12::secret;

const BLOCK: usize = 16;

/// The oracle and, for checking only, the true prefix length.
fn make_oracle() -> (impl Fn(&[u8]) -> Vec<u8>, usize) {
    let mut rng = Rng::new(14);
    let key = rng.bytes(16);
    let prefix_len = rng.randint(5, 40) as usize;
    let prefix = rng.bytes(prefix_len);
    let secret = secret();
    let oracle = move |data: &[u8]| ecb_encrypt(&key, &pkcs7_pad(&[&prefix, data, &secret].concat(), 16));
    (oracle, prefix_len)
}

/// Index of the first block that equals the next one.
fn first_double(ct: &[u8]) -> Option<usize> {
    blocks(ct).windows(2).position(|pair| pair[0] == pair[1])
}

pub fn solve() -> (String, Value) {
    let (oracle, true_prefix_len) = make_oracle();

    // 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
    //    The extra bytes beyond 32 are exactly what completes the prefix's last block.
    let mut probe = Vec::new();
    let mut found = None;
    for n in 2 * BLOCK..3 * BLOCK {
        let double = first_double(&oracle(&vec![b'A'; n]));
        probe.push(json!({"n": n, "double": double.map_or(-1, |j| j as i64)}));
        if let Some(start) = double {
            found = Some((n, start));
            break;
        }
    }
    let (n, start) = found.expect("no repeated blocks: the oracle is not ECB");
    let align = n - 2 * BLOCK; // bytes needed to finish the prefix's last block
    let prefix_len = start * BLOCK - align;

    // 2. Secret length, as in challenge 12 but behind the aligned prefix.
    let base = oracle(&vec![b'A'; align]).len();
    let mut k = 1;
    while oracle(&vec![b'A'; align + k]).len() == base {
        k += 1;
    }
    let secret_len = base - start * BLOCK - k;

    // 3. The challenge 12 attack, with every block index shifted by `start`.
    let mut recovered: Vec<u8> = Vec::new();
    let mut steps = Vec::new();
    for i in 0..secret_len {
        let pad = BLOCK - 1 - i % BLOCK;
        let known = [&vec![b'A'; pad], &recovered[..]].concat();
        let tail = &known[known.len() - (BLOCK - 1)..];
        let mut query = vec![b'A'; align];
        for c in 0..=255 {
            query.extend_from_slice(tail);
            query.push(c);
        }
        query.extend_from_slice(&known[..pad]);
        let ct = oracle(&query);
        let out = &blocks(&ct)[start..];
        let target = out[256 + i / BLOCK];
        let byte = out.iter().position(|&b| b == target).expect("target block exists") as u8;
        recovered.push(byte);
        steps.push(json!({
            "i": i, "pad": pad, "block": i / BLOCK,
            "tail": hex_encode(tail), "target": hex_encode(target), "byte": byte,
        }));
    }

    let text = String::from_utf8(recovered).expect("secret is not UTF-8");
    let first_line = text.split('\n').next().unwrap_or_default().to_string();
    let data = json!({
        "probe": probe,
        "align": align,
        "start_block": start,
        "prefix_len": prefix_len,
        "prefix_len_correct": prefix_len == true_prefix_len,
        "secret_len": secret_len,
        "steps": steps,
        "recovered": text,
    });
    (first_line, data)
}
