//! Challenge 21 — Implement the MT19937 Mersenne Twister RNG.
use cryptopals::{temper_stages, Mt19937};
use serde_json::{json, Value};

/// The reference implementation's default seed.
const SEED: u32 = 5489;
/// Its well-known first output.
const KNOWN_FIRST: u32 = 3_499_211_612;

pub fn solve() -> (String, Value) {
    let mut gen = Mt19937::new(SEED);
    let mut first = 0;
    let mut steps = Vec::new();
    for i in 0..10 {
        let raw = gen.raw();
        let stages = temper_stages(raw);
        if i == 0 {
            first = stages[3];
        }
        steps.push(json!({"index": i, "raw": raw, "stages": stages}));
    }
    let data = json!({
        "seed": SEED,
        "state_head": Mt19937::new(SEED).state[..6], // state right after seeding, before the first twist
        "steps": steps,
        "known_first": KNOWN_FIRST,
        "matches": first == KNOWN_FIRST,
    });
    (first.to_string(), data)
}
