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
mod c17;
mod c18;
mod c19;
mod c20;
mod c21;
mod c22;
mod c23;
mod c24;
mod c25;
mod c26;
mod c27;
mod c28;
mod c29;
mod c30;
mod c31;
mod c32;
mod c33;
mod c34;
mod c35;
mod c36;
mod c37;
mod c38;
mod c39;
mod c40;
mod c41;
mod c42;
mod c43;
mod c44;
mod c45;
mod c46;
mod c47;
mod c48;
mod c49;
mod c50;
mod c51;
mod c52;
mod c53;
mod c54;
mod c55;
mod c57;
mod c58;
mod c59;
mod c61;

const SOLVERS: [fn() -> (String, Value); 61] = [
    c01::solve, c02::solve, c03::solve, c04::solve,
    c05::solve, c06::solve, c07::solve, c08::solve,
    c09::solve, c10::solve, c11::solve, c12::solve,
    c13::solve, c14::solve, c15::solve, c16::solve,
    c17::solve, c18::solve, c19::solve, c20::solve,
    c21::solve, c22::solve, c23::solve, c24::solve,
    c25::solve, c26::solve, c27::solve, c28::solve,
    c29::solve, c30::solve, c31::solve, c32::solve,
    c33::solve, c34::solve, c35::solve, c36::solve,
    c37::solve, c38::solve, c39::solve, c40::solve,
    c41::solve, c42::solve, c43::solve, c44::solve,
    c45::solve, c46::solve, c47::solve, c48::solve,
    c49::solve, c50::solve, c51::solve, c52::solve,
    c53::solve, c54::solve, c55::solve, missing,
    c57::solve, c58::solve, c59::solve, missing,
    c61::solve,
];

/// Fills the table slots of challenges that have no Rust solution yet.
fn missing() -> (String, Value) {
    eprintln!("this challenge is not implemented in Rust");
    std::process::exit(1);
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|arg| arg.parse().ok())
        .filter(|n| (1..=SOLVERS.len()).contains(n))
        .expect("usage: cryptopals <1..61>");
    let start = Instant::now();
    let (answer, data) = SOLVERS[n - 1]();
    let elapsed_us = start.elapsed().as_micros() as u64;
    print!("{}", json!({
        "challenge": n, "language": "rust", "answer": answer,
        "elapsed_us": elapsed_us, "data": data,
    }));
}
