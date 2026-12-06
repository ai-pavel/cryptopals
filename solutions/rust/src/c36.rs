//! Challenge 36 — Implement Secure Remote Password (SRP).
//!
//! The server proves nothing about the password it does not already store, and an eavesdropper sees
//! only values that do not allow an offline guess. Both sides must arrive at the same secret S.
use cryptopals::{client_proof, hex_encode, hexnum, nist_p, rand_below, Rng, SrpServer, NIST_G};
use num_bigint::BigUint;
use serde_json::{json, Value};

const EMAIL: &str = "alice@example.com";
const PASSWORD: &[u8] = b"correct horse battery staple";

fn login(rng: &mut Rng, server: &mut SrpServer, password: &[u8]) -> Value {
    let n = nist_p();
    let a = rand_below(rng, &n);
    let big_a = BigUint::from(NIST_G).modpow(&a, &n);
    let (salt, big_b) = server.hello(rng, &big_a);
    let (proof, s) = client_proof(&salt, password, &a, &big_a, &big_b);
    let ok = server.check(&proof);
    json!({
        "A": hexnum(&big_a), "B": hexnum(&big_b), "salt": hex_encode(&salt), "proof": hex_encode(&proof),
        "client_s": hexnum(&s), "server_s": hexnum(&server.s), "ok": ok,
    })
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(36);
    let mut server = SrpServer::new(&mut rng, PASSWORD);
    let good = login(&mut rng, &mut server, PASSWORD);
    let bad = login(&mut rng, &mut server, b"wrong password");
    let answer = if good["ok"] == true && bad["ok"] == false { "OK" } else { "FAIL" };
    let data = json!({"email": EMAIL, "verifier": hexnum(&server.v), "good": good, "bad": bad});
    (answer.to_string(), data)
}
