//! Challenge 23 — Clone an MT19937 RNG from its output.
//!
//! Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
//! and from then on our copy produces the same numbers as the original.
use cryptopals::{untemper, untemper_stages, Mt19937, Rng, MT_N};
use serde_json::{json, Value};

const PREDICT: usize = 1000;

pub fn solve() -> (String, Value) {
    let mut victim = Mt19937::new(Rng::new(23).u32());
    let outputs: Vec<u32> = (0..MT_N).map(|_| victim.next_u32()).collect();

    let mut clone = Mt19937::from_state(outputs.iter().map(|&y| untemper(y)).collect());
    let (mut hits, mut sample) = (0, Vec::new());
    for i in 0..PREDICT {
        let (real, ours) = (victim.next_u32(), clone.next_u32());
        hits += usize::from(real == ours);
        if i < 8 {
            sample.push(json!({"real": real, "predicted": ours}));
        }
    }

    let steps: Vec<Value> = outputs[..8]
        .iter()
        .enumerate()
        .map(|(i, &y)| json!({"index": i, "out": y, "stages": untemper_stages(y)}))
        .collect();
    let data = json!({
        "observed": MT_N,
        "steps": steps,
        "sample": sample,
        "hits": hits,
        "predict": PREDICT,
    });
    (format!("{hits}/{PREDICT}"), data)
}
