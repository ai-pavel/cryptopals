//! Challenge 13 — ECB cut-and-paste.
//!
//! ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
//! We build a block that decrypts to "admin" + padding and paste it after "...&role=".
use cryptopals::{ecb_decrypt, ecb_encrypt, hex_blocks, hex_encode, pkcs7_pad, pkcs7_unpad, Rng};
use serde_json::{json, Map, Value};

fn key() -> Vec<u8> {
    Rng::new(13).bytes(16)
}

fn parse_kv(text: &str) -> Map<String, Value> {
    text.split('&')
        .map(|pair| pair.split_once('=').expect("pair without '='"))
        .map(|(k, v)| (k.to_string(), json!(v)))
        .collect()
}

fn profile_for(email: &str) -> String {
    let email = email.replace(['&', '='], ""); // eat the metacharacters
    format!("email={email}&uid=10&role=user")
}

fn oracle(email: &str) -> Vec<u8> {
    ecb_encrypt(&key(), &pkcs7_pad(profile_for(email).as_bytes(), 16))
}

/// One oracle call: its ciphertext and the trace step.
/// `plain` is what happens inside the oracle; the attacker only sees `cipher`.
fn step(title: &str, email: &str, take: &[usize]) -> (Vec<u8>, Value) {
    let padded = pkcs7_pad(profile_for(email).as_bytes(), 16);
    let ct = oracle(email);
    let trace = json!({
        "title": title, "email_hex": hex_encode(email.as_bytes()),
        "plain": hex_blocks(&padded), "cipher": hex_blocks(&ct), "take": take,
    });
    (ct, trace)
}

pub fn solve() -> (String, Value) {
    // "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
    let email_a = "foo12@bar.com";
    // 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
    let email_b = "A".repeat(10) + &String::from_utf8_lossy(&pkcs7_pad(b"admin", 16));

    let (ct_a, a) = step("prefix", email_a, &[0, 1]);
    let (ct_b, b) = step("admin", &email_b, &[1]);
    let forged = [&ct_a[..32], &ct_b[16..32]].concat();

    let padded = ecb_decrypt(&key(), &forged);
    let decrypted = String::from_utf8_lossy(pkcs7_unpad(&padded).expect("bad padding")).into_owned();
    let profile = parse_kv(&decrypted);
    let role = profile["role"].as_str().unwrap_or_default().to_string();
    let data = json!({
        "steps": [a, b],
        "forged": hex_blocks(&forged),
        "decrypted": decrypted,
        "profile": profile,
    });
    (role, data)
}
