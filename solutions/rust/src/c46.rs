//! Challenge 46 — RSA parity oracle.
//!
//! The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
//! ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
use cryptopals::{base64_decode, from_bytes, hex_encode, rsa_decrypt, rsa_keygen, to_bytes, Rng};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde_json::{json, Value};

const SECRET: &str = "VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==";
const KEEP_EVERY: u64 = 8; // the trace keeps every 8th of the 1024 steps

pub fn solve() -> (String, Value) {
    let secret = base64_decode(SECRET);
    let key = rsa_keygen(&mut Rng::new(46), 512);
    let (n, e) = (&key.n, BigUint::from(key.e));
    let is_even = |c: &BigUint| !rsa_decrypt(&key, c).bit(0);

    let mut c = from_bytes(&secret).modpow(&e, n);
    let double = BigUint::from(2u32).modpow(&e, n);

    // The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
    let (mut lo, mut hi, bits) = (BigUint::zero(), BigUint::one(), n.bits());
    let mut steps = Vec::new();
    for i in 1..=bits {
        c = c * &double % n;
        let even = is_even(&c);
        (lo, hi) = (lo * 2u32, hi * 2u32);
        if even {
            hi -= 1u32; // no wrap: the plaintext is in the lower half
        } else {
            lo += 1u32; // wrapped past n: the upper half
        }
        if i % KEEP_EVERY == 0 || i == bits {
            let upper = n * &hi >> i;
            steps.push(json!({"i": i, "even": even, "upper": hex_encode(&to_bytes(&upper))}));
        }
    }

    let recovered = to_bytes(&(n * &hi >> bits));
    let text = String::from_utf8(recovered.clone()).unwrap();
    let data = json!({
        "bits": bits,
        "queries": bits,
        "keep_every": KEEP_EVERY,
        "steps": steps,
        "recovered": text,
        "correct": recovered == secret,
    });
    (text, data)
}
