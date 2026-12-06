//! Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.
//!
//! The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
//! so the "shared secret" is zero and the attacker can derive the same key.
use cryptopals::{hex_encode, nist_p, open_sealed, seal, Party, Rng, NIST_G};
use num_bigint::BigUint;
use num_traits::{ToPrimitive, Zero};
use serde_json::{json, Value};

const MESSAGE: &str = "Ice ice baby, too cold";

fn text(s: &BigUint, packet: &[u8]) -> String {
    String::from_utf8(open_sealed(s, packet).expect("wrong key")).unwrap()
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(34);
    let (p, g) = (nist_p(), BigUint::from(NIST_G));
    let (mut alice, mut bob) = (Party::default(), Party::default());
    let step = |from: &str, to: &str, what: &str, note: &str| {
        json!({"from": from, "to": to, "what": what, "note": note})
    };

    // A -> M -> B: the attacker swaps A for p.
    let big_a = alice.keygen(&mut rng, &p, &g);
    let big_b = bob.keygen(&mut rng, &p, &g);
    bob.finish(&p);
    // B -> M -> A: the attacker swaps B for p.
    alice.finish(&p);

    // Both sides now hold s = 0; the attacker knows that without knowing a or b.
    let zero = BigUint::zero();
    let packet_a = seal(&mut rng, &alice.s, MESSAGE.as_bytes());
    let seen_a = text(&zero, &packet_a);
    let packet_b = seal(&mut rng, &bob.s, text(&bob.s, &packet_a).as_bytes());
    let seen_b = text(&zero, &packet_b);

    let data = json!({
        "log": [
            step("A", "M", "p, g, A", "real_public"),
            step("M", "B", "p, g, p", "replaced"),
            step("B", "M", "B", "real_public"),
            step("M", "A", "p", "replaced"),
            step("A", "B", "AES-CBC(msg) + iv", "relayed"),
            step("B", "A", "AES-CBC(msg) + iv", "relayed"),
        ],
        "public_differ": big_a != big_b,
        "s_alice": alice.s.to_u64(),
        "s_bob": bob.s.to_u64(),
        "packet_a": hex_encode(&packet_a),
        "packet_b": hex_encode(&packet_b),
        "attacker_reads_a": seen_a,
        "attacker_reads_b": seen_b,
        "echo_received": text(&alice.s, &packet_b),
    });
    (seen_a, data)
}
