//! Challenge 33 — Implement Diffie-Hellman.
//!
//! Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
//! value to your own secret gives the same number on both sides.
use cryptopals::{hex_encode, hexnum, nist_p, rand_below, sha1, to_bytes, Rng, NIST_G};
use num_bigint::BigUint;
use num_traits::ToPrimitive;
use serde_json::{json, Value};

struct Exchange {
    p: BigUint,
    g: BigUint,
    a: BigUint,
    b: BigUint,
    big_a: BigUint,
    big_b: BigUint,
    s_alice: BigUint,
    s_bob: BigUint,
}

impl Exchange {
    fn new(rng: &mut Rng, p: BigUint, g: BigUint) -> Self {
        let (a, b) = (rand_below(rng, &p), rand_below(rng, &p));
        let (big_a, big_b) = (g.modpow(&a, &p), g.modpow(&b, &p));
        let (s_alice, s_bob) = (big_b.modpow(&a, &p), big_a.modpow(&b, &p));
        Exchange { p, g, a, b, big_a, big_b, s_alice, s_bob }
    }

    /// The trace shows the toy numbers as they are and the big ones as hex.
    fn to_json(&self, show: fn(&BigUint) -> Value) -> Value {
        json!({
            "p": show(&self.p), "g": show(&self.g), "a": show(&self.a), "b": show(&self.b),
            "A": show(&self.big_a), "B": show(&self.big_b),
            "s_alice": show(&self.s_alice), "s_bob": show(&self.s_bob),
        })
    }
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(33);
    let small = Exchange::new(&mut rng, BigUint::from(37u32), BigUint::from(5u32));
    let big = Exchange::new(&mut rng, nist_p(), BigUint::from(NIST_G));
    // 128 bits of key material from the shared secret.
    let key = hex_encode(&sha1(&to_bytes(&big.s_alice))[..16]);
    let data = json!({
        "small": small.to_json(|n| json!(n.to_u64())),
        "big": big.to_json(|n| json!(hexnum(n))),
        "match": small.s_alice == small.s_bob && big.s_alice == big.s_bob,
        "key": key,
    });
    (key, data)
}
