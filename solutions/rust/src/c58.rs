//! Challenge 58 — Pollard's Method for Catching Kangaroos.
//!
//! When a discrete logarithm is known to lie in an interval, it can be found in about the square
//! root of the interval's size. Combined with the residues from small-subgroup confinement, this
//! recovers a secret even when the small subgroups reveal only part of it.
use cryptopals::{confine, hexnum, kangaroo, small_factors, Bob, Rng};
use num_bigint::BigUint;
use num_traits::{One, ToPrimitive, Zero};
use serde_json::{json, Value};

const P: &str = "11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740\
    642369848233294239851519212341844337347119899874391456329785623";
const Q: &str = "335062023296420808191071248367701059461";
const G: &str = "62295233533396129697815926608474108588988135873845993997829017993606363556674025855516778300\
    9058567397963466103140082647486611657350811560630587013183357";
const Y_20: &str = "77600738480326895053950057056773658766546291892980527757545976074466175586003940767648142\
    36081991643094239886772481052254010323780165093955236429914607119";
const Y_40: &str = "93888974780133995506941146144987906910341874530893552596026140741329188438998332773974481\
    44245883225611726912025846772975325932794909655215329941809013733";

pub fn solve() -> (String, Value) {
    let [p, q, g, y_20, y_40] = [P, Q, G, Y_20, Y_40].map(|text| text.parse::<BigUint>().unwrap());
    let zero = BigUint::zero();

    // The two sample targets from the statement.
    let samples: Vec<Value> = [(20u32, &y_20), (40, &y_40)]
        .into_iter()
        .map(|(bits, y)| {
            let run = kangaroo(&p, &g, y, &zero, &(BigUint::one() << bits));
            json!({
                "index": run.index.to_u64(), "k": run.k,
                "tame_steps": run.tame_steps, "wild_steps": run.wild_steps,
                "range_bits": bits, "correct": g.modpow(&run.index, &p) == *y,
            })
        })
        .collect();

    // Bob again: the small subgroups give only x mod r this time.
    let mut rng = Rng::new(58);
    let mut bob = Bob::new(&mut rng, &p, &g, &q);
    let (n, r, steps) = confine(&mut rng, &mut bob, &p, &small_factors(&((&p - 1u32) / &q)), &q);
    // x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
    let y_shifted = &bob.public * g.modpow(&(&q - &n), &p) % &p;
    let range = (&q - 1u32) / &r;
    let run = kangaroo(&p, &g.modpow(&r, &p), &y_shifted, &zero, &range);
    let x = &n + &run.index * &r;

    let data = json!({
        "samples": samples,
        "steps": steps,
        "known_bits": r.bits(),
        "q_bits": q.bits(),
        "residue": hexnum(&n),
        "range_bits": range.bits(),
        "kangaroo": {
            "k": run.k, "tame_steps": run.tame_steps, "wild_steps": run.wild_steps,
            "m": hexnum(&run.index),
        },
        "secret": hexnum(&x),
        "correct": x == bob.secret,
    });
    (hexnum(&x), data)
}
