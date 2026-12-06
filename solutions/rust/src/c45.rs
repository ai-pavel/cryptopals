//! Challenge 45 — DSA parameter tampering.
//!
//! If an attacker may choose the generator g, signatures stop meaning anything:
//! g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
//! g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
use cryptopals::{dsa_digest, hexnum, invmod, rand_below, Dsa, Rng};
use num_bigint::BigUint;
use num_traits::Zero;
use serde_json::{json, Value};

const MESSAGES: [&str; 2] = ["Hello, world", "Goodbye, world"];

pub fn solve() -> (String, Value) {
    let mut dsa = Dsa::new();
    let mut rng = Rng::new(45);
    let x = rand_below(&mut rng, &(&dsa.q - 1u32)) + 1u32;
    let k = rand_below(&mut rng, &(&dsa.q - 1u32)) + 1u32;
    let digests = MESSAGES.map(|m| dsa_digest(m.as_bytes()));

    // g = 0: the public key and every r collapse to 0.
    dsa.g = BigUint::zero();
    let y0 = dsa.public_key(&x);
    let (r0, s0) = dsa.sign(&x, &digests[0], &k, false);
    let zero_accepts = digests.each_ref().map(|h| dsa.verify(&y0, h, &r0, &s0, false));
    let zero = json!({
        "y": hexnum(&y0), "r": hexnum(&r0), "s": hexnum(&s0),
        "accepts": zero_accepts,
        "strict_accepts": digests.each_ref().map(|h| dsa.verify(&y0, h, &r0, &s0, true)),
    });

    // g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
    dsa.g = &dsa.p + 1u32;
    let y1 = dsa.public_key(&x);
    let z = rand_below(&mut rng, &(&dsa.q - 1u32)) + 1u32;
    let r1 = y1.modpow(&z, &dsa.p) % &dsa.q;
    let s1 = &r1 * invmod(&z, &dsa.q) % &dsa.q;
    let one_accepts = digests.each_ref().map(|h| dsa.verify(&y1, h, &r1, &s1, true));
    let one = json!({
        "y": hexnum(&y1), "z": hexnum(&z), "r": hexnum(&r1), "s": hexnum(&s1),
        "accepts": one_accepts,
    });

    let forged = zero_accepts.iter().chain(&one_accepts).filter(|&&ok| ok).count();
    (format!("{forged}/4"), json!({"messages": MESSAGES, "g_zero": zero, "g_p_plus_1": one}))
}
