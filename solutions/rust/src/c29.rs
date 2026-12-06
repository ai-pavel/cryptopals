//! Challenge 29 — Break a SHA-1 keyed MAC using length extension.
//!
//! A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
//! a valid MAC for key || message || padding || extra without ever knowing the key.
use cryptopals::{hex_encode, md_padding, sha1, sha1_from, Rng};
use serde_json::{json, Value};

const MESSAGE: &str = "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon";
const EXTRA: &str = ";admin=true";

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(29);
    let key_len = rng.randint(4, 24) as usize;
    let key = rng.bytes(key_len); // the attacker knows neither the key nor its length
    let verify = |message: &[u8], tag: &[u8]| sha1(&[&key, message].concat()) == tag;

    let tag = sha1(&[&key, MESSAGE.as_bytes()].concat());
    // The digest is the internal state a..e.
    let mut registers = [0u32; 5];
    for (register, word) in registers.iter_mut().zip(tag.chunks(4)) {
        *register = u32::from_be_bytes(word.try_into().unwrap());
    }

    let (mut steps, mut forged_message, mut forged_tag) = (Vec::new(), Vec::new(), Vec::new());
    let mut guessed_len = 0;
    for key_len in 0..=32 {
        // The padding the server's hash already absorbed.
        let glue = md_padding(key_len + MESSAGE.len(), true);
        let candidate = [MESSAGE.as_bytes(), &glue, EXTRA.as_bytes()].concat();
        let new_tag = sha1_from(EXTRA.as_bytes(), registers, key_len + MESSAGE.len() + glue.len());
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
