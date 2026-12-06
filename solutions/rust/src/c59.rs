//! Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.
//!
//! The point addition formulas never use the curve's b. If Alice does not check that the point she
//! receives is on her curve, we can send points from other curves (same a, different b) that have
//! small-order subgroups, learn her secret modulo each small order, and combine the residues.
use cryptopals::{crt, hexnum, hmac_sha256, rand_below, small_factors, Curve, Point, Rng, CURVE_B};
use num_bigint::BigUint;
use num_traits::One;
use serde_json::{json, Value};

const MESSAGE: &[u8] = b"crazy flamboyant for the rap enjoyment";
/// Curves that differ from ours only in b, with the number of points on each (given in the statement).
const WEAK_CURVES: [(u32, u128); 3] = [
    (210, 233970423115425145550826547352470124412),
    (504, 233970423115425145544350131142039591210),
    (727, 233970423115425145545378039958152057148),
];

fn mac(point: &Point, message: &[u8]) -> Vec<u8> {
    let key = point.as_ref().map_or("O".to_string(), |(x, y)| format!("{x},{y}"));
    hmac_sha256(key.as_bytes(), message)
}

pub fn solve() -> (String, Value) {
    let curve = Curve::new();
    let n = &curve.n;
    let mut rng = Rng::new(59);
    let mut scalar = || rand_below(&mut rng, &(n - 1u32)) + 1u32;

    // A normal handshake works: both sides derive the same point.
    let (a_secret, b_secret) = (scalar(), scalar());
    let handshake_ok = curve.mul(&a_secret, &curve.mul(&b_secret, &curve.g))
        == curve.mul(&b_secret, &curve.mul(&a_secret, &curve.g));

    // Alice answers any point with a MAC keyed by secret * point; she never validates the point.
    let secret = scalar();
    let mut queries = 0;
    let mut alice = |point: &Point| {
        queries += 1;
        mac(&curve.mul(&secret, point), MESSAGE)
    };

    let (mut residues, mut moduli, mut steps) = (Vec::new(), Vec::new(), Vec::new());
    let mut product = BigUint::one();
    for (b, order) in WEAK_CURVES {
        let order = BigUint::from(order);
        for r in small_factors(&order) {
            let modulus = BigUint::from(r);
            if r == 2 || moduli.contains(&modulus) || product > *n {
                continue;
            }
            let mut h = None;
            while h.is_none() {
                // a point of order r on the weak curve
                h = curve.mul(&(&order / r), &curve.random_point(&mut rng, b));
            }
            let tag = alice(&h);
            let (mut k, mut residue) = (None, 0u32);
            while mac(&k, MESSAGE) != tag {
                // k runs through 0*h, 1*h, 2*h, ...
                k = curve.add(&k, &h);
                residue += 1;
            }
            residues.push(BigUint::from(residue));
            moduli.push(modulus);
            product *= r;
            steps.push(json!({
                "b": b, "r": r, "x": hexnum(&h.as_ref().unwrap().0),
                "on_real_curve": curve.on_curve(&h, CURVE_B),
                "on_weak_curve": curve.on_curve(&h, b), "residue": residue,
            }));
        }
    }

    let (x, modulus) = crt(&residues, &moduli);
    let data = json!({
        "base_order_is_n": curve.mul(n, &curve.g).is_none(),
        "handshake_ok": handshake_ok,
        "real_b": CURVE_B,
        "steps": steps,
        "queries": queries,
        "modulus_bits": modulus.bits(),
        "n_bits": n.bits(),
        "secret": hexnum(&x),
        "correct": x == secret,
    });
    (hexnum(&x), data)
}
