//! Challenge 30 — Break an MD4 keyed MAC using length extension.
//!
//! The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
use cryptopals::{hex_encode, md4, md4_from, md_padding, Rng};
use serde_json::{json, Value};

const MESSAGE: &str = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";
const EXTRA: &str = ";admin=true";

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(30);
    let key_len = rng.randint(4, 24) as usize;
    let key = rng.bytes(key_len); // the attacker knows neither the key nor its length
    let verify = |message: &[u8], tag: &[u8]| md4(&[&key, message].concat()) == tag;

    let tag = md4(&[&key, MESSAGE.as_bytes()].concat());
    let mut registers = [0u32; 4];
    for (register, word) in registers.iter_mut().zip(tag.chunks(4)) {
        *register = u32::from_le_bytes(word.try_into().unwrap());
    }

    let (mut steps, mut forged_message, mut forged_tag) = (Vec::new(), Vec::new(), Vec::new());
    let mut guessed_len = 0;
    for key_len in 0..=32 {
        let glue = md_padding(key_len + MESSAGE.len(), false);
        let candidate = [MESSAGE.as_bytes(), &glue, EXTRA.as_bytes()].concat();
        let new_tag = md4_from(EXTRA.as_bytes(), registers, key_len + MESSAGE.len() + glue.len());
        let ok = verify(&candidate, &new_tag);
        steps.push(json!({
            "key_len": key_len, "glue_len": glue.len(), "tag": hex_encode(&new_tag), "valid": ok,
        }));
        guessed_len = key_len;
        if ok {
            (forged_message, forged_tag) = (candidate, new_tag);
            break;
        }
    }

    let data = json!({
        "test_vector": {"input": "abc", "md4": hex_encode(&md4(b"abc")),
                        "expected": "a448017aaf21d8525fc10ae87aa6729d"},
        "message": MESSAGE,
        "extra": EXTRA,
        "original_tag": hex_encode(&tag),
        "registers": registers,
        "steps": steps,
        "key_len": guessed_len,
        "key_len_correct": guessed_len == key.len(),
        "forged_message": hex_encode(&forged_message),
        "forged_tag": hex_encode(&forged_tag),
        "accepted": verify(&forged_message, &forged_tag),
    });
    (hex_encode(&forged_tag), data)
}
