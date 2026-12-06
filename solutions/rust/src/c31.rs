//! Challenge 31 — Implement and break HMAC-SHA1 with an artificial timing leak.
//!
//! The server compares the signature byte by byte and pauses 50 ms after each byte. A request with
//! one more correct byte takes 50 ms longer, so the signature can be guessed one byte at a time.
use cryptopals::{hex_encode, timing_attack, TimingServer};
use serde_json::{json, Value};

const FILE: &str = "foo";
const DELAY_US: u64 = 50_000;

pub fn solve() -> (String, Value) {
    let mut server = TimingServer::new(31, DELAY_US, FILE.as_bytes());
    let (signature, steps) = timing_attack(&mut server, 1);
    let (ok, _) = server.request(&signature);
    let data = json!({
        "file": FILE,
        "delay_us": DELAY_US,
        "rounds": 1,
        "steps": steps,
        "requests": server.requests,
        "signature": hex_encode(&signature),
        "accepted": ok,
        // What the same attack would cost against a real server that really sleeps.
        "real_time_s": server.clock_us / 1_000_000,
    });
    (hex_encode(&signature), data)
}
