//! Challenge 41 — Implement unpadded message recovery oracle.
//!
//! Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
//! by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
use std::collections::HashSet;

use cryptopals::{from_bytes, hexnum, invmod, rand_below, rsa_decrypt, rsa_keygen, sha1, to_bytes, RsaKey, Rng};
use num_bigint::BigUint;
use serde_json::{json, Value};

const MESSAGE: &[u8] = b"{ time: 1356304276, social: '555-55-5555' }";

/// Decrypts anything once; remembers hashes of what it has already seen.
struct Server {
    key: RsaKey,
    seen: HashSet<Vec<u8>>,
}

impl Server {
    fn decrypt(&mut self, c: &BigUint) -> Result<BigUint, &'static str> {
        if !self.seen.insert(sha1(&to_bytes(c))) {
            return Err("replay");
        }
        Ok(rsa_decrypt(&self.key, c))
    }
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(41);
    let key = rsa_keygen(&mut rng, 256);
    let (n, e) = (key.n.clone(), BigUint::from(key.e));
    let mut server = Server { key, seen: HashSet::new() };
    let c = from_bytes(MESSAGE).modpow(&e, &n);
    server.decrypt(&c).unwrap(); // the legitimate user already sent it

    let rejected = server.decrypt(&c).is_err();

    let s = rand_below(&mut rng, &(&n - 2u32)) + 2u32;
    let c_blinded = s.modpow(&e, &n) * &c % &n;
    let p_blinded = server.decrypt(&c_blinded).unwrap();
    let recovered = String::from_utf8(to_bytes(&(&p_blinded * invmod(&s, &n) % &n))).unwrap();

    let data = json!({
        "n": hexnum(&n), "e": server.key.e, "c": hexnum(&c),
        "replay_rejected": rejected,
        "s": hexnum(&s),
        "c_blinded": hexnum(&c_blinded),
        "p_blinded": hexnum(&p_blinded),
        "recovered": recovered,
    });
    (recovered, data)
}
