//! Challenge 16 — CBC bitflipping attacks.
//!
//! In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
//! Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
//! (and scrambles plaintext block i-1, which we do not care about).
use cryptopals::{cbc_decrypt, cbc_encrypt, hex_blocks, pkcs7_pad, pkcs7_unpad, Rng};
use serde_json::{json, Value};

const PREFIX: &[u8] = b"comment1=cooking%20MCs;userdata=";
const SUFFIX: &[u8] = b";comment2=%20like%20a%20pound%20of%20bacon";

/// The server side: it alone knows the key and the IV.
struct Server {
    key: Vec<u8>,
    iv: Vec<u8>,
}

impl Server {
    fn new() -> Self {
        let mut rng = Rng::new(16);
        Server { key: rng.bytes(16), iv: rng.bytes(16) }
    }

    fn encrypt(&self, userdata: &str) -> Vec<u8> {
        let quoted = userdata.replace(';', "%3B").replace('=', "%3D");
        let plain = [PREFIX, quoted.as_bytes(), SUFFIX].concat();
        cbc_encrypt(&self.key, &self.iv, &pkcs7_pad(&plain, 16))
    }

    fn decrypt(&self, ct: &[u8]) -> Vec<u8> {
        let padded = cbc_decrypt(&self.key, &self.iv, ct);
        pkcs7_unpad(&padded).expect("bad padding").to_vec()
    }

    fn is_admin(&self, ct: &[u8]) -> bool {
        let needle = b";admin=true;";
        self.decrypt(ct).windows(needle.len()).any(|window| window == needle)
    }
}

pub fn solve() -> (String, Value) {
    let server = Server::new();
    // ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
    let userdata = ":admin<true:";
    let original = server.encrypt(userdata);
    let before = server.decrypt(&original);
    let mut ct = original.clone();

    // The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
    let target_block = PREFIX.len() / 16;
    let mut steps = Vec::new();
    for offset in [0, 6, 11] {
        let pos = (target_block - 1) * 16 + offset;
        let old = ct[pos];
        ct[pos] ^= 1;
        let now = server.decrypt(&ct);
        steps.push(json!({
            "block": target_block - 1, "offset": offset,
            "ct_before": old, "ct_after": ct[pos],
            "pt_before": before[target_block * 16 + offset],
            "pt_after": now[target_block * 16 + offset],
            "cipher": hex_blocks(&ct),
            "plain": hex_blocks(&now),
        }));
    }

    let admin = server.is_admin(&ct);
    let data = json!({
        "userdata": userdata,
        "target_block": target_block,
        "cipher": hex_blocks(&original),
        "plain": hex_blocks(&before),
        "admin_before": server.is_admin(&original),
        "steps": steps,
        "admin_after": admin,
    });
    (admin.to_string(), data)
}
