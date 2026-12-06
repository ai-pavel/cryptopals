//! Challenge 44 — DSA nonce recovery from repeated nonce.
//!
//! r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
//! two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
use std::collections::HashMap;
use std::fs;

use cryptopals::{fingerprint, hexnum, invmod, sub_mod, Dsa};
use num_bigint::BigUint;
use serde_json::{json, Value};

const Y: &str = "\
    2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519\
    b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d\
    83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821";
const EXPECTED_FINGERPRINT: &str = "ca8f6f7c66fa362d40760d135b763eb8527d3d52";

struct Signature {
    msg: String,
    s: BigUint,
    r: BigUint,
    m: BigUint,
}

fn parse(text: &str, radix: u32) -> BigUint {
    BigUint::parse_bytes(text.as_bytes(), radix).expect("invalid number")
}

/// Records of four "name: value" lines: msg, s and r in decimal, m in hex.
fn read_signatures(path: &str) -> Vec<Signature> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let values: Vec<&str> = text.lines().map(|line| line.split_once(": ").expect("name: value").1).collect();
    values
        .chunks_exact(4)
        .map(|v| Signature { msg: v[0].into(), s: parse(v[1], 10), r: parse(v[2], 10), m: parse(v[3], 16) })
        .collect()
}

pub fn solve() -> (String, Value) {
    let dsa = Dsa::new();
    let sigs = read_signatures("data/44.txt");

    // Group signatures by r; any group with two members shares a nonce.
    let (mut first_with_r, mut pairs) = (HashMap::new(), Vec::new());
    for (i, sig) in sigs.iter().enumerate() {
        match first_with_r.get(&sig.r) {
            Some(&first) => pairs.push([first, i]),
            None => drop(first_with_r.insert(&sig.r, i)),
        }
    }

    let [i, j] = pairs[0];
    let (a, b) = (&sigs[i], &sigs[j]);
    let k = sub_mod(&a.m, &b.m, &dsa.q) * invmod(&sub_mod(&a.s, &b.s, &dsa.q), &dsa.q) % &dsa.q;
    let x = dsa.key_from_nonce(&a.m, &a.r, &a.s, &k);

    let print = fingerprint(&x);
    let data = json!({
        "signatures": sigs.iter().map(|s| json!({
            "msg": s.msg, "r": hexnum(&s.r), "s": hexnum(&s.s), "m": hexnum(&s.m),
        })).collect::<Vec<_>>(),
        "pairs": pairs,
        "used": [i, j],
        "k": hexnum(&k),
        "x": hexnum(&x),
        "public_key_matches": dsa.public_key(&x) == parse(Y, 16),
        "fingerprint": print,
        "fingerprint_ok": print == EXPECTED_FINGERPRINT,
    });
    (print, data)
}
