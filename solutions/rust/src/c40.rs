//! Challenge 40 — Implement an E=3 RSA Broadcast attack.
//!
//! The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
//! The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
use cryptopals::{from_bytes, hexnum, icbrt, invmod, rsa_keygen, to_bytes, Rng};
use num_bigint::BigUint;
use num_traits::Zero;
use serde_json::{json, Value};

const MESSAGE: &[u8] = b"The same secret sent to three friends";

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(40);
    let m = from_bytes(MESSAGE);
    // All the attacker sees: (n, c) for each of the three keys.
    let captured: Vec<(BigUint, BigUint)> = (0..3)
        .map(|_| rsa_keygen(&mut rng, 256).n)
        .map(|n| (n.clone(), m.modpow(&BigUint::from(3u32), &n)))
        .collect();

    // CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
    let big_n: BigUint = captured.iter().map(|(n, _)| n).product();
    let (mut terms, mut total) = (Vec::new(), BigUint::zero());
    for (n, c) in &captured {
        let ms = &big_n / n;
        let term = c * &ms * invmod(&ms, n);
        terms.push(hexnum(&(&term % &big_n)));
        total += term;
    }
    let cube = total % &big_n; // equals m^3 exactly, because m^3 < n0 * n1 * n2
    let root = icbrt(&cube);

    let text = String::from_utf8(to_bytes(&root)).unwrap();
    let data = json!({
        "captured": captured.iter().map(|(n, c)| json!({"n": hexnum(n), "c": hexnum(c)})).collect::<Vec<_>>(),
        "terms": terms,
        "cube": hexnum(&cube),
        "root": hexnum(&root),
        "exact": root.pow(3) == cube,
        "message": text,
    });
    (text, data)
}
