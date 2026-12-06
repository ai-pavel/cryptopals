//! Challenge 24 — Create the MT19937 stream cipher and break it.
//!
//! The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
//! enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
use cryptopals::{hex_encode, mt_crypt, mt_keystream, xor, Rng};
use serde_json::{json, Value};

const KNOWN: &str = "AAAAAAAAAAAAAA";
/// Virtual clock, as in challenge 22.
const START: u32 = 1_700_000_000;
/// How far back a token's timestamp is searched, in seconds.
const WINDOW: u32 = 3600;

/// Is this token just MT19937 seeded with a recent timestamp? Returns the seed or -1.
fn time_seed_of(token: &[u8], now: u32) -> i64 {
    (now - WINDOW + 1..=now)
        .rev()
        .find(|&t| mt_keystream(t, token.len()) == token)
        .map_or(-1, i64::from)
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(24);
    let seed = rng.randint(0, 0xFFFF);
    let prefix_len = rng.randint(4, 20) as usize;
    let prefix = rng.bytes(prefix_len);
    let ct = mt_crypt(seed, &[&prefix, KNOWN.as_bytes()].concat());

    // Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
    let tail = &ct[prefix_len..];
    let want = xor(tail, KNOWN.as_bytes()); // the keystream those bytes must have had
    let found = (0..0x10000)
        .find(|&guess| mt_keystream(guess, ct.len())[prefix_len..] == want)
        .expect("no seed matches");
    let plaintext = mt_crypt(found, &ct);

    // Part 2: is this password-reset token just MT19937 seeded with a recent timestamp?
    let issued = START + rng.randint(0, 600);
    let now = issued + rng.randint(1, 600);
    let weak_token = mt_keystream(issued, 16);
    let strong_token = rng.bytes(16); // stands in for a token from a real random source

    let data = json!({
        "ciphertext": hex_encode(&ct),
        "prefix_len": prefix_len,
        "known": KNOWN,
        "seed": found,
        "seeds_tried": found + 1,
        "correct": found == seed,
        "plaintext": hex_encode(&plaintext),
        "tokens": [
            {"token": hex_encode(&weak_token), "seed": time_seed_of(&weak_token, now), "now": now},
            {"token": hex_encode(&strong_token), "seed": time_seed_of(&strong_token, now), "now": now},
        ],
    });
    (found.to_string(), data)
}
