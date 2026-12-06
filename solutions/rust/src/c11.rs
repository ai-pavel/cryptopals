//! Challenge 11 — An ECB/CBC detection oracle.
//!
//! The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
//! identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
use cryptopals::{cbc_encrypt, count_repeats, ecb_encrypt, hex_blocks, pkcs7_pad, Rng};
use serde_json::{json, Value};

const TRIALS: usize = 16;
/// Long enough to give two identical blocks after any 5-10 byte prefix.
const PROBE: [u8; 48] = [b'A'; 48];

/// What the oracle secretly did, for checking only.
struct Secret {
    mode: &'static str,
    prefix_len: usize,
    suffix_len: usize,
}

fn oracle(rng: &mut Rng, data: &[u8]) -> (Vec<u8>, Secret) {
    let key = rng.bytes(16);
    let prefix_len = rng.randint(5, 10) as usize;
    let prefix = rng.bytes(prefix_len);
    let suffix_len = rng.randint(5, 10) as usize;
    let suffix = rng.bytes(suffix_len);
    let padded = pkcs7_pad(&[&prefix, data, &suffix].concat(), 16);
    if rng.randint(0, 1) == 0 {
        return (ecb_encrypt(&key, &padded), Secret { mode: "ECB", prefix_len, suffix_len });
    }
    let iv = rng.bytes(16);
    (cbc_encrypt(&key, &iv, &padded), Secret { mode: "CBC", prefix_len, suffix_len })
}

fn detect(ct: &[u8]) -> &'static str {
    if count_repeats(ct) > 0 { "ECB" } else { "CBC" }
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(11);
    let (mut steps, mut correct) = (Vec::new(), 0);
    for trial in 1..=TRIALS {
        let (ct, secret) = oracle(&mut rng, &PROBE);
        let guess = detect(&ct);
        correct += usize::from(guess == secret.mode);
        steps.push(json!({
            "trial": trial, "mode": secret.mode,
            "prefix_len": secret.prefix_len, "suffix_len": secret.suffix_len,
            "blocks": hex_blocks(&ct), "repeats": count_repeats(&ct), "guess": guess,
        }));
    }
    let data = json!({"probe_len": PROBE.len(), "steps": steps, "correct": correct});
    (format!("{correct}/{TRIALS}"), data)
}
