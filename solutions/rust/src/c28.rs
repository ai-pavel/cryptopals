//! Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message).
use cryptopals::{hex_encode, sha1, Rng};
use serde_json::{json, Value};

const MESSAGE: &str = "transfer 100 coins to alice";

fn mac(key: &[u8], message: &str) -> Vec<u8> {
    sha1(&[key, message.as_bytes()].concat())
}

pub fn solve() -> (String, Value) {
    let key = Rng::new(28).bytes(16);
    let verify = |message: &str, tag: &[u8]| mac(&key, message) == tag;

    let tag = mac(&key, MESSAGE);
    let tampered = MESSAGE.replace("100", "900");
    // Without the key the best an outsider can do is hash the message alone.
    let keyless = sha1(tampered.as_bytes());
    let checks = json!([
        {"case": "original", "message": MESSAGE, "tag": hex_encode(&tag), "valid": verify(MESSAGE, &tag)},
        {"case": "tampered_message", "message": tampered, "tag": hex_encode(&tag),
         "valid": verify(&tampered, &tag)},
        {"case": "tag_without_key", "message": tampered, "tag": hex_encode(&keyless),
         "valid": verify(&tampered, &keyless)},
    ]);
    let data = json!({
        "test_vector": {"input": "abc", "sha1": hex_encode(&sha1(b"abc")),
                        "expected": "a9993e364706816aba3e25717850c26c9cd0d89d"},
        "key_len": key.len(),
        "checks": checks,
    });
    (hex_encode(&tag), data)
}
