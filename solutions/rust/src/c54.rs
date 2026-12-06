//! Challenge 54 — Kelsey and Kohno's Nostradamus Attack.
//!
//! Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
//! funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
//! final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
use cryptopals::{md_block, MdHash, Rng};
use serde_json::{json, Value};

const BITS: u32 = 16;
const INIT: u32 = 0x5EED;
const K: usize = 5;
const MESSAGE_BLOCKS: usize = 4;
const RESULT: &str = "Final score: Boston 5, New York 3. I knew it all along.";

pub fn solve() -> (String, Value) {
    let mut md = MdHash::new(BITS);
    let mut rng = Rng::new(54);

    // 1. Before the event: 2^K distinct leaf states, collided pairwise level by level.
    let mut leaves = Vec::new();
    while leaves.len() < 1 << K {
        let s = rng.randint(0, (1 << BITS) - 1);
        if !leaves.contains(&s) {
            leaves.push(s);
        }
    }
    // Each level lists its nodes as (state, the block that leads to the next level).
    let (mut levels, mut states) = (Vec::new(), leaves.clone());
    while states.len() > 1 {
        let (mut nodes, mut next) = (Vec::new(), Vec::new());
        for pair in states.chunks(2) {
            let (a, b, out, _) = md.collide(pair[0], pair[1]);
            nodes.extend([(pair[0], a), (pair[1], b)]);
            next.push(out);
        }
        levels.push(nodes);
        states = next;
    }
    let root = states[0];
    let total_len = 16 * (MESSAGE_BLOCKS + 1 + K); // message + glue block + K blocks down the funnel
    let commitment = md.finish(root, total_len);
    let build_calls = md.calls;

    // 2. After the event: write the real result, then find a glue block into any leaf.
    let message = format!("{RESULT:<width$}", width = 16 * MESSAGE_BLOCKS);
    let h = md.absorb(INIT, message.as_bytes());
    let (glue, leaf) = (0u64..)
        .find_map(|t| {
            let state = md.compress(h, &md_block(t));
            Some((t, leaves.iter().position(|&s| s == state)?))
        })
        .unwrap();

    // 3. Follow the funnel from that leaf to the root.
    let (mut forged, mut path, mut pos) = ([message.as_bytes(), &md_block(glue)].concat(), Vec::new(), leaf);
    for nodes in &levels {
        forged.extend(md_block(nodes[pos].1));
        path.push(pos);
        pos /= 2;
    }

    let final_hash = md.hash(&forged, INIT);
    let data = json!({
        "bits": BITS, "k": K,
        "levels": levels.iter().map(|nodes| {
            nodes.iter().map(|(state, block)| json!({"state": state, "block": block})).collect()
        }).collect::<Vec<Vec<_>>>(),
        "root": root,
        "commitment": commitment,
        "build_calls": build_calls,
        "message": message,
        "glue": {"block": glue, "tries": glue + 1, "leaf": leaf},
        "path": path,
        "forged_blocks": forged.len() / 16,
        "final": final_hash,
        "match": final_hash == commitment && forged.len() == total_len,
        "expected_glue_cost": 1 << (BITS as usize - K),
    });
    (format!("{commitment:04x}"), data)
}
