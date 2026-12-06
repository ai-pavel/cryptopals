//! Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.
//!
//! The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
//! "public key" of small order r, his answer depends only on his secret modulo r, which we can find
//! by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
use cryptopals::{confine, hexnum, small_factors, Bob, Rng};
use num_bigint::BigUint;
use serde_json::{json, Value};

const P: &str = "71997739973919110306099993177739412743227643334286989217363396439283464537000853588029739004\
    85592910475480089726140708102474957429903531369589969318716771";
const G: &str = "45653563970957406554368545034838268321361061416395634877324381953436904376061178283180424182\
    38184896212352329118608100083187535033402010599512641674644143";
const Q: &str = "236234353446506858198510045061214171961";

pub fn solve() -> (String, Value) {
    let [p, g, q] = [P, G, Q].map(|text| text.parse::<BigUint>().unwrap());
    let mut rng = Rng::new(57);
    let mut bob = Bob::new(&mut rng, &p, &g, &q);
    let factors = small_factors(&((&p - 1u32) / &q));
    let (x, modulus, steps) = confine(&mut rng, &mut bob, &p, &factors, &q);
    let mac_checks: u64 = steps.iter().map(|step| step["tries"].as_u64().unwrap()).sum();
    let data = json!({
        "q_bits": q.bits(),
        "factors": factors,
        "steps": steps,
        "modulus_bits": modulus.bits(),
        "queries": bob.queries,
        "mac_checks": mac_checks,
        "secret": hexnum(&x),
        "correct": x == bob.secret,
    });
    (hexnum(&x), data)
}
