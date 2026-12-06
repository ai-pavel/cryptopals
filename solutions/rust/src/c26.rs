//! Challenge 26 — CTR bitflipping.
//!
//! In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
//! plaintext bit — and, unlike CBC, nothing else is damaged.
use cryptopals::{ctr, hex_encode, Rng};
use serde_json::{json, Value};

const PREFIX: &[u8] = b"comment1=cooking%20MCs;userdata=";
const SUFFIX: &[u8] = b";comment2=%20like%20a%20pound%20of%20bacon";
const NONCE: u64 = 0;

/// The server side: it alone knows the key.
struct Server {
    key: Vec<u8>,
}

impl Server {
    fn encrypt(&self, userdata: &str) -> Vec<u8> {
        let quoted = userdata.replace(';', "%3B").replace('=', "%3D");
        ctr(&self.key, NONCE, &[PREFIX, quoted.as_bytes(), SUFFIX].concat())
    }

    fn decrypt(&self, ct: &[u8]) -> Vec<u8> {
        ctr(&self.key, NONCE, ct)
    }

    fn is_admin(&self, ct: &[u8]) -> bool {
        let needle = b";admin=true;";
        self.decrypt(ct).windows(needle.len()).any(|window| window == needle)
    }
}

pub fn solve() -> (String, Value) {
    let server = Server { key: Rng::new(26).bytes(16) };
    let userdata = ":admin<true:"; // one bit away from ";admin=true;" and not quoted
    let original = server.encrypt(userdata);
    let before = server.decrypt(&original);
    let mut ct = original.clone();

    let mut steps = Vec::new();
    for offset in [0, 6, 11] {
        let pos = PREFIX.len() + offset; // our data sits right after the known prefix
        let old = ct[pos];
        ct[pos] ^= 1;
        let now = server.decrypt(&ct);
        steps.push(json!({
            "pos": pos, "offset": offset, "ct_before": old, "ct_after": ct[pos],
            "pt_before": before[pos], "pt_after": now[pos], "plain": hex_encode(&now),
        }));
    }

    let admin = server.is_admin(&ct);
    let data = json!({
        "userdata": userdata,
        "start": PREFIX.len(),
        "cipher": hex_encode(&original),
        "plain": hex_encode(&before),
        "admin_before": server.is_admin(&original),
        "steps": steps,
        "cipher_after": hex_encode(&ct),
        "admin_after": admin,
    });
    (admin.to_string(), data)
}
