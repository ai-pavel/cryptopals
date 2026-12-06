//! Challenge 37 — Break SRP with a zero key.
//!
//! The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
//! S is 0 no matter what the password is, so the client can compute the proof without knowing it.
use cryptopals::{dec, hex_encode, hexnum, hmac_sha256, nist_p, sha256, Rng, SrpServer};
use num_bigint::BigUint;
use num_traits::Zero;
use serde_json::{json, Value};

const PASSWORD: &[u8] = b"correct horse battery staple";

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(37);
    let mut server = SrpServer::new(&mut rng, PASSWORD);
    let n = nist_p();
    let (mut cases, mut accepted) = (Vec::new(), 0);
    for (name, big_a) in [("0", BigUint::zero()), ("N", n.clone()), ("2N", 2u32 * &n)] {
        let (salt, _) = server.hello(&mut rng, &big_a);
        let proof = hmac_sha256(&sha256(&dec(&BigUint::zero())), &salt); // we know S will be 0
        let ok = server.check(&proof);
        accepted += ok as usize;
        cases.push(json!({"A": name, "server_s": hexnum(&server.s), "proof": hex_encode(&proof), "ok": ok}));
    }
    (format!("{accepted}/{}", cases.len()), json!({"cases": cases}))
}
