//! Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.
//!
//! With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
//! not enough. Repeating each measurement and comparing the totals averages the noise away.
use cryptopals::{hex_encode, timing_attack, TimingServer, JITTER_US};
use serde_json::{json, Value};

const FILE: &str = "foo";
const DELAY_US: u64 = 500;
const ROUNDS: u32 = 80;

pub fn solve() -> (String, Value) {
    // First show that the challenge 31 method (a single measurement) now fails.
    let mut naive_server = TimingServer::new(32, DELAY_US, FILE.as_bytes());
    let (naive, _) = timing_attack(&mut naive_server, 1);
    let (naive_ok, _) = naive_server.request(&naive);
    let naive_prefix = naive.iter().zip(&naive_server.expected).take_while(|(a, b)| a == b).count();

    let mut server = TimingServer::new(32, DELAY_US, FILE.as_bytes());
    let (signature, steps) = timing_attack(&mut server, ROUNDS);
    let (ok, _) = server.request(&signature);
    let data = json!({
        "file": FILE,
        "delay_us": DELAY_US,
        "jitter_us": JITTER_US,
        "naive": {"rounds": 1, "accepted": naive_ok, "correct_bytes": naive_prefix},
        "rounds": ROUNDS,
        "steps": steps,
        "requests": server.requests,
        "real_time_s": server.clock_us / 1_000_000,
        "signature": hex_encode(&signature),
        "accepted": ok,
    });
    (hex_encode(&signature), data)
}
