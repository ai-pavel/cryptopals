//! Challenge 53 — Kelsey and Schneier's Expandable Messages.
//!
//! A long message passes through many intermediate hash states. Hitting any one of them is far
//! easier than hitting the final hash. The length in the padding would give the trick away, so we
//! first build an "expandable message": a prefix that can be made any length without changing its hash.
use std::collections::HashMap;

use cryptopals::{md_block, MdHash, Rng};
use serde_json::{json, Value};

const BITS: u32 = 16;
const INIT: u32 = 0x5EED;
const K: usize = 8;

/// One step of the expandable message: a single block, or `extra` dummy blocks and a last block.
struct Pair {
    extra: usize,
    short: u64,
    long_last: u64,
    state: u32,
    tries: u64,
}

pub fn solve() -> (String, Value) {
    let mut md = MdHash::new(BITS);
    let original = Rng::new(53).bytes(16 << K); // 2^K blocks
    let target = md.hash(&original, INIT);

    // 1. Expandable message: K pairs (one block) vs (2^i dummy blocks + one block), same output state.
    let (mut pairs, mut h) = (Vec::new(), INIT);
    let dummy = md_block(0);
    for extra in (0..K).rev().map(|i| 1 << i) {
        let long_start = md.absorb(h, &dummy.repeat(extra));
        let (short, long_last, state, tries) = md.collide(h, long_start);
        pairs.push(Pair { extra, short, long_last, state, tries });
        h = state;
    }

    // 2. Every intermediate state of the original, by the number of blocks consumed.
    let (mut blocks_at, mut s) = (HashMap::new(), INIT);
    for (i, block) in original.chunks(16).enumerate() {
        s = md.compress(s, block);
        if i + 1 > K {
            blocks_at.entry(s).or_insert(i + 1); // the prefix needs at least K blocks plus the bridge
        }
    }

    // 3. A bridge block from the expandable message's end into one of those states.
    let bridge = (0u64..).find(|&t| blocks_at.contains_key(&md.compress(h, &md_block(t)))).unwrap();
    let index = blocks_at[&md.compress(h, &md_block(bridge))]; // hashed once more, as the reference does

    // 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
    let extra = index - 1 - K;
    let (mut prefix, mut chosen) = (Vec::new(), Vec::new());
    for p in &pairs {
        let take_long = extra & p.extra != 0;
        chosen.push(take_long);
        if take_long {
            prefix.extend(dummy.repeat(p.extra));
        }
        prefix.extend(md_block(if take_long { p.long_last } else { p.short }));
    }
    let forged = [&prefix, &md_block(bridge)[..], &original[16 * index..]].concat();

    let forged_hash = md.hash(&forged, INIT);
    let data = json!({
        "bits": BITS, "blocks": 1 << K,
        "pairs": pairs.iter().map(|p| json!({
            "extra": p.extra, "short": p.short, "long_last": p.long_last, "state": p.state, "tries": p.tries,
        })).collect::<Vec<_>>(),
        "bridge": {"block": bridge, "tries": bridge + 1, "index": index},
        "chosen": chosen,
        "prefix_blocks": prefix.len() / 16,
        "target": target, "forged_hash": forged_hash,
        "same_length": forged.len() == original.len(),
        "differ": forged != original,
        "match": forged_hash == target,
        "calls": md.calls,
        "brute_force_cost": 1 << BITS,
    });
    (format!("{forged_hash:04x}"), data)
}
