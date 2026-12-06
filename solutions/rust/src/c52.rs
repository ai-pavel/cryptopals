//! Challenge 52 — Iterated Hash Function Multicollisions.
//!
//! In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
//! each position can use either block of its pair. That makes concatenating two hashes far weaker
//! than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
use std::collections::HashMap;

use cryptopals::{hex_encode, md_block, MdHash};
use serde_json::{json, Value};

const F_BITS: u32 = 16;
const G_BITS: u32 = 20;
const F_INIT: u32 = 0x5EED;
const G_INIT: u32 = 0xC0FFE;

/// The first two equal values: (index of the first, index of the second, the value).
fn first_repeat(states: &[u32]) -> Option<(usize, usize, u32)> {
    let mut first = HashMap::new();
    states.iter().enumerate().find_map(|(index, &s)| first.insert(s, index).map(|earlier| (earlier, index, s)))
}

pub fn solve() -> (String, Value) {
    let (mut f, mut g) = (MdHash::new(F_BITS), MdHash::new(G_BITS));
    let (mut pairs, mut steps) = (Vec::new(), Vec::new());
    let mut h = F_INIT;
    let mut g_states = vec![G_INIT]; // g's state after every combination of the pairs so far

    let (i, j, g_hash) = loop {
        // One more collision in the cheap hash f doubles the pool of colliding messages.
        let (a, b, next, tries) = f.collide(h, h);
        pairs.push([a, b]);
        steps.push(json!({"n": pairs.len(), "state": h, "a": a, "b": b, "next": next, "tries": tries}));
        h = next;

        // Extend every message in the pool by either block and hash it with g.
        g_states = g_states.iter().flat_map(|&s| [a, b].map(|choice| g.compress(s, &md_block(choice)))).collect();

        // Once the pool is big enough, look for a birthday collision in g.
        let big_enough = pairs.len() as u32 >= G_BITS / 2;
        if let Some(found) = big_enough.then(|| first_repeat(&g_states)).flatten() {
            break found;
        }
    };

    // Message number `index`: bit k (from the top) picks block a or b of pair k.
    let n = pairs.len();
    let message = |index: usize| -> Vec<u8> {
        pairs.iter().enumerate().flat_map(|(k, pair)| md_block(pair[(index >> (n - 1 - k)) & 1])).collect()
    };

    let data = json!({
        "f_bits": F_BITS, "g_bits": G_BITS,
        "steps": steps,
        "pool": 1 << n,
        "f_calls": f.calls, "g_calls": g.calls,
        "naive_cost": 1 << ((F_BITS + G_BITS) / 2),
        "pick_a": i, "pick_b": j,
        "message_a": hex_encode(&message(i)), "message_b": hex_encode(&message(j)),
        "f_hash": h, "g_hash": g_hash,
        "differ": message(i) != message(j),
    });
    (format!("{h:04x}{g_hash:05x}"), data)
}
