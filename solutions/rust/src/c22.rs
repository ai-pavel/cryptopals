//! Challenge 22 — Crack an MT19937 seed.
//!
//! A generator seeded with the current time has only as many possible seeds as there were seconds
//! recently. We replay the clock backwards until the first output matches.
//! The waiting is simulated with a virtual clock, so the run is instant and reproducible.
use cryptopals::{Mt19937, Rng};
use serde_json::{json, Value};

/// Virtual "now" at the beginning, Unix seconds.
const START: u32 = 1_700_000_000;

/// Waits, seeds with the timestamp, waits again. Returns (first output, time now, secret seed).
fn routine(rng: &mut Rng) -> (u32, u32, u32) {
    let seed = START + rng.randint(40, 1000);
    let now = seed + rng.randint(40, 1000);
    (Mt19937::new(seed).next_u32(), now, seed)
}

pub fn solve() -> (String, Value) {
    let (output, now, true_seed) = routine(&mut Rng::new(22));

    let (mut tried, mut found, mut recent) = (0, None, Vec::new());
    for t in (now - 3599..=now).rev() {
        let value = Mt19937::new(t).next_u32();
        tried += 1;
        recent.push(json!({"t": t, "out": value, "match": value == output}));
        if value == output {
            found = Some(t);
            break;
        }
    }

    let data = json!({
        "output": output,
        "now": now,
        "tried": tried,
        "steps": recent[recent.len().saturating_sub(12)..], // the last candidates before the hit
        "seed": found,
        "correct": found == Some(true_seed),
    });
    (found.map_or("None".into(), |t| t.to_string()), data)
}
