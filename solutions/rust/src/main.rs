//! Runs one challenge: solutions/rust/target/release/cryptopals <number>.
//!
//! Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
use std::time::Instant;

use serde_json::{json, Value};

mod c01;
mod c02;
mod c03;
mod c04;
mod c05;
mod c06;
mod c07;
mod c08;
mod c09;
mod c10;
mod c11;
mod c12;
mod c13;
mod c14;
mod c15;
mod c16;

const SOLVERS: [fn() -> (String, Value); 16] = [
    c01::solve, c02::solve, c03::solve, c04::solve,
    c05::solve, c06::solve, c07::solve, c08::solve,
    c09::solve, c10::solve, c11::solve, c12::solve,
    c13::solve, c14::solve, c15::solve, c16::solve,
];

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse().ok())
        .filter(|n| (1..=SOLVERS.len()).contains(n))
        .expect("usage: cryptopals <1..16>");
    let start = Instant::now();
    let (answer, data) = SOLVERS[n - 1]();
    let elapsed_us = start.elapsed().as_micros() as u64;
    print!("{}", json!({
        "challenge": n, "language": "rust", "answer": answer,
        "elapsed_us": elapsed_us, "data": data,
    }));
}
