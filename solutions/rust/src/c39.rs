//! Challenge 39 — Implement RSA.
//!
//! Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
//! decryption are a single modular exponentiation each.
use cryptopals::{from_bytes, hexnum, invmod, rsa_keygen, to_bytes, Rng};
use num_bigint::BigUint;
use num_traits::ToPrimitive;
use serde_json::{json, Value};

const MESSAGE: &[u8] = b"RSA is just modular exponentiation";

/// The rows of extended Euclid, for the visualization.
fn egcd_steps(mut a: i64, mut b: i64) -> Vec<Value> {
    let (mut rows, mut x0, mut x1) = (Vec::new(), 1, 0);
    while b != 0 {
        let q = a / b;
        rows.push(json!({"a": a, "b": b, "q": q, "x": x0}));
        (a, b) = (b, a - q * b);
        (x0, x1) = (x1, x0 - q * x1);
    }
    rows.push(json!({"a": a, "b": 0, "q": 0, "x": x0}));
    rows
}

pub fn solve() -> (String, Value) {
    let big = |n: u32| BigUint::from(n);

    // A toy key from a prime table, small enough to follow by hand.
    let (p, q, e) = (71u32, 89u32, 3u32);
    let (n, et) = (p * q, (p - 1) * (q - 1));
    let d = invmod(&big(e), &big(et));
    let c = big(42).modpow(&big(e), &big(n));
    let small = json!({
        "p": p, "q": q, "n": n, "et": et, "e": e, "d": d.to_u64(), "m": 42,
        "c": c.to_u64(), "back": c.modpow(&d, &big(n)).to_u64(),
    });

    // A real-sized key: two 256-bit primes.
    let key = rsa_keygen(&mut Rng::new(39), 256);
    let m = from_bytes(MESSAGE);
    let c = m.modpow(&big(key.e), &key.n);
    let back = String::from_utf8(to_bytes(&c.modpow(&key.d, &key.n))).unwrap();

    let data = json!({
        "invmod_check": {
            "a": 17, "m": 3120, "result": invmod(&big(17), &big(3120)).to_u64(), "expected": 2753,
        },
        "egcd": egcd_steps(17, 3120),
        "small": small,
        "big": {
            "p": hexnum(&key.p), "q": hexnum(&key.q), "n": hexnum(&key.n), "e": key.e,
            "d": hexnum(&key.d), "m": hexnum(&m), "c": hexnum(&c),
        },
        "decrypted": back,
    });
    (back, data)
}
