//! Challenge 38 — Offline dictionary attack on simplified SRP.
//!
//! Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
//! b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
use cryptopals::{
    dec, from_bytes, hash_int, hex_encode, hexnum, hmac_sha256, nist_p, rand_below, read_lines, sha256, Rng,
    NIST_G,
};
use num_bigint::BigUint;
use serde_json::{json, Value};

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(38);
    let (n, g) = (nist_p(), BigUint::from(NIST_G));
    let words = read_lines("data/38.txt");
    let password = &words[rng.randint(0, words.len() as u32 - 1) as usize]; // the victim's secret

    // The client talks to what it believes is the server.
    let a = rand_below(&mut rng, &n);
    let big_a = g.modpow(&a, &n);
    // The attacker answers with values of its own choosing.
    let salt = rng.bytes(16);
    let b = rand_below(&mut rng, &n);
    let big_b = g.modpow(&b, &n);
    let u = from_bytes(&rng.bytes(16));
    // The client computes its proof from the password.
    let x = hash_int(&[&salt, password.as_bytes()]);
    let s_client = big_b.modpow(&(a + &u * x), &n);
    let proof = hmac_sha256(&sha256(&dec(&s_client)), &salt);

    // Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
    let (mut steps, mut found) = (Vec::new(), "");
    for word in &words {
        let x_guess = hash_int(&[&salt, word.as_bytes()]);
        let s = (&big_a * g.modpow(&(x_guess * &u), &n)).modpow(&b, &n);
        let hit = hmac_sha256(&sha256(&dec(&s)), &salt) == proof;
        steps.push(json!({"word": word, "match": hit}));
        if hit {
            found = word;
            break;
        }
    }

    let data = json!({
        "dictionary_size": words.len(),
        "A": hexnum(&big_a),
        "B": hexnum(&big_b),
        "u": hexnum(&u),
        "salt": hex_encode(&salt),
        "proof": hex_encode(&proof),
        "steps": steps,
        "password": found,
        "correct": found == password,
    });
    (found.to_string(), data)
}
