//! Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.
//!
//! If the attacker controls g, the shared secret collapses to a value the attacker can name:
//! g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
use cryptopals::{hexnum, nist_p, open_sealed, seal, Party, Rng};
use num_bigint::BigUint;
use num_traits::{One, Zero};
use serde_json::{json, Value};

const MESSAGE: &str = "Ice ice baby, too cold";

fn run(rng: &mut Rng, name: &str, g: &BigUint) -> Value {
    let p = nist_p();
    let (mut alice, mut bob) = (Party::default(), Party::default());
    // The attacker rewrites g during the negotiation, so both sides accept the bad group.
    let (big_a, big_b) = (alice.keygen(rng, &p, g), bob.keygen(rng, &p, g));
    alice.finish(&big_b);
    bob.finish(&big_a);
    let packet = seal(rng, &alice.s, MESSAGE.as_bytes());

    // What the attacker deduces from g and the public values alone.
    let last = &p - 1u32;
    let guess = match name {
        "1" => BigUint::one(),
        "p" => BigUint::zero(),
        // g = p - 1: every power is 1 or p - 1; s = p - 1 only if both exponents are odd.
        _ if big_a == last && big_b == last => last,
        _ => BigUint::one(),
    };
    let reads = String::from_utf8(open_sealed(&guess, &packet).expect("wrong key")).unwrap();

    json!({
        "g": name, "A": hexnum(&big_a), "B": hexnum(&big_b), "s_guess": hexnum(&guess),
        "s_correct": guess == alice.s && guess == bob.s, "attacker_reads": reads,
    })
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(35);
    let p = nist_p();
    let cases = [
        run(&mut rng, "1", &BigUint::one()),
        run(&mut rng, "p", &p),
        run(&mut rng, "p-1", &(&p - 1u32)),
    ];
    let broken = cases.iter().filter(|c| c["s_correct"] == true && c["attacker_reads"] == MESSAGE).count();
    (format!("{broken}/{}", cases.len()), json!({"message": MESSAGE, "cases": cases}))
}
