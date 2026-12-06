//! Challenge 43 — DSA key recovery from nonce.
//!
//! The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
//! k until g^k mod p mod q equals r, then solve the signing equation for the private key.
use cryptopals::{dsa_digest, fingerprint, hexnum, rand_below, Dsa, Rng};
use num_bigint::BigUint;
use num_traits::One;
use serde_json::{json, Value};

const MESSAGE: &[u8] = b"For those that envy a MC it can be hazardous to your health\n\
    So be friendly, a matter of life and death, just like a etch-a-sketch\n";
const Y: &str = "\
    84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc\
    d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb\
    095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17";
const R: &str = "548099063082341131477253921760299949438196259240";
const S: &str = "857042759984254168557880549501802188789837994940";
const EXPECTED_FINGERPRINT: &str = "0954edd5e0afe5542a4adf012611a91912a3ec16";

pub fn solve() -> (String, Value) {
    let dsa = Dsa::new();
    let parse = |text: &str, radix| BigUint::parse_bytes(text.as_bytes(), radix).unwrap();
    let (y, r, s) = (parse(Y, 16), parse(R, 10), parse(S, 10));

    // Our own DSA works: sign and verify with a fresh key.
    let mut rng = Rng::new(43);
    let x_own = rand_below(&mut rng, &(&dsa.q - 1u32)) + 1u32;
    let k_own = rand_below(&mut rng, &(&dsa.q - 1u32)) + 1u32;
    let h_own = dsa_digest(b"hello, DSA");
    let (r_own, s_own) = dsa.sign(&x_own, &h_own, &k_own, true);
    let y_own = dsa.public_key(&x_own);
    let own = json!({
        "r": hexnum(&r_own), "s": hexnum(&s_own),
        "valid": dsa.verify(&y_own, &h_own, &r_own, &s_own, true),
        "tampered_valid": dsa.verify(&y_own, &(&h_own + 1u32), &r_own, &s_own, true),
        "key_from_known_nonce": dsa.key_from_nonce(&h_own, &r_own, &s_own, &k_own) == x_own,
    });

    // The attack: walk through g^k for k = 1, 2, ... (one multiplication per step).
    let h = dsa_digest(MESSAGE);
    let mut gk = BigUint::one();
    let found = (1u32..1 << 16)
        .find(|_| {
            gk = &gk * &dsa.g % &dsa.p;
            &gk % &dsa.q == r
        })
        .expect("the nonce is below 2^16");
    let k = BigUint::from(found);
    let x = dsa.key_from_nonce(&h, &r, &s, &k);

    let print = fingerprint(&x);
    let data = json!({
        "digest": hexnum(&h),
        "own": own,
        "k": found,
        "x": hexnum(&x),
        "public_key_matches": dsa.public_key(&x) == y,
        "resigned_matches": dsa.sign(&x, &h, &k, true) == (r, s),
        "fingerprint": print,
        "fingerprint_ok": print == EXPECTED_FINGERPRINT,
    });
    (print, data)
}
