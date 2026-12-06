//! Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).
//!
//! A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
//! anyone can construct a different public key under which someone else's signature verifies:
//! in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
use cryptopals::{
    crt, from_bytes, hex_decode, hexnum, invmod, is_probable_prime, rand_below, rsa_keygen, sha1, sha256, Curve,
    Point, Rng,
};
use num_bigint::BigUint;
use num_traits::One;
use serde_json::{json, Value};

const MESSAGE: &str = "I, Alice, wrote this";
const ASN1_SHA1: &str = "3021300906052b0e03021a05000414";
const PRIME_BITS: u64 = 260;

/// The odd primes below 2000: nothing composite in that range survives division by 3..43.
fn small_primes() -> Vec<u32> {
    (3..2000).step_by(2).filter(|n| (3..45).step_by(2).all(|d| d >= *n || n % d != 0)).collect()
}

fn digest(curve: &Curve, message: &[u8]) -> BigUint {
    from_bytes(&sha256(message)) % &curve.n
}

fn ecdsa_sign(curve: &Curve, message: &[u8], d: &BigUint, k: &BigUint) -> (BigUint, BigUint) {
    let n = &curve.n;
    let r = curve.mul(k, &curve.g).unwrap().0 % n;
    let s = (digest(curve, message) + d * &r) * invmod(k, n) % n;
    (r, s)
}

fn ecdsa_verify(curve: &Curve, message: &[u8], (r, s): &(BigUint, BigUint), public: &Point, base: &Point) -> bool {
    let n = &curve.n;
    let w = invmod(s, n);
    let point = curve.add(&curve.mul(&(digest(curve, message) * &w % n), base), &curve.mul(&(r * &w % n), public));
    point.is_some_and(|(x, _)| x % n == *r)
}

/// PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest.
fn pad(message: &[u8], size: usize) -> BigUint {
    let tail = [vec![0], hex_decode(ASN1_SHA1), sha1(message)].concat();
    from_bytes(&[vec![0, 1], vec![0xFF; size - 2 - tail.len()], tail].concat())
}

/// A prime p = 2 * (product of distinct small primes) + 1 for which every number in `roots` is a
/// primitive root. Returns (p, the small primes, candidates tried).
fn smooth_prime(rng: &mut Rng, banned: &[u32], roots: [&BigUint; 2]) -> (BigUint, Vec<u32>, u32) {
    let primes = small_primes();
    let mut tries = 0;
    loop {
        tries += 1;
        let (mut chosen, mut product) = (Vec::new(), BigUint::from(2u32));
        while product.bits() < PRIME_BITS {
            let f = primes[rng.randint(0, primes.len() as u32 - 1) as usize];
            if !chosen.contains(&f) && !banned.contains(&f) {
                chosen.push(f);
                product *= f;
            }
        }
        let p = &product + 1u32;
        if !is_probable_prime(&p) {
            continue;
        }
        let is_root = |g: &BigUint| [2].iter().chain(&chosen).all(|&f| !g.modpow(&(&product / f), &p).is_one());
        if roots.into_iter().all(is_root) {
            chosen.sort_unstable();
            return (p, chosen, tries);
        }
    }
}

/// Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time.
fn dlog_smooth(g: &BigUint, y: &BigUint, p: &BigUint, factors: &[u32]) -> BigUint {
    let (mut residues, mut moduli) = (Vec::new(), Vec::new());
    for &f in [2].iter().chain(factors) {
        // Both now live in the subgroup of order f.
        let exponent = (p - 1u32) / f;
        let (gf, yf) = (g.modpow(&exponent, p), y.modpow(&exponent, p));
        let (mut e, mut cur) = (0u32, BigUint::one());
        while cur != yf {
            cur = cur * &gf % p;
            e += 1;
        }
        residues.push(BigUint::from(e));
        moduli.push(BigUint::from(f));
    }
    crt(&residues, &moduli).0
}

pub fn solve() -> (String, Value) {
    let curve = Curve::new();
    let n = &curve.n;
    let message = MESSAGE.as_bytes();
    let mut rng = Rng::new(61);
    let pair = |point: &Point| point.as_ref().map(|(x, y)| [hexnum(x), hexnum(y)]);

    // --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
    let d = rand_below(&mut rng, &(n - 1u32)) + 1u32;
    let q_alice = curve.mul(&d, &curve.g);
    let sig = ecdsa_sign(&curve, message, &d, &(rand_below(&mut rng, &(n - 1u32)) + 1u32));
    let (r, s) = &sig;
    let d_eve = rand_below(&mut rng, &(n - 1u32)) + 1u32;
    let (u1, u2) = (digest(&curve, message) * invmod(s, n) % n, r * invmod(s, n) % n);
    let big_r = curve.add(&curve.mul(&u1, &curve.g), &curve.mul(&u2, &q_alice)); // the point the verifier reconstructs
    let g_eve = curve.mul(&invmod(&(u1 + u2 * &d_eve), n), &big_r);
    let q_eve = curve.mul(&d_eve, &g_eve);
    let eve_verifies_ecdsa = ecdsa_verify(&curve, message, &sig, &q_eve, &g_eve);
    let ecdsa = json!({
        "r": hexnum(r), "s": hexnum(s),
        "alice_key": pair(&q_alice),
        "eve_base": pair(&g_eve),
        "eve_key": pair(&q_eve),
        "alice_verifies": ecdsa_verify(&curve, message, &sig, &q_alice, &curve.g),
        "eve_verifies": eve_verifies_ecdsa,
        "eve_base_has_order_n": curve.mul(n, &g_eve).is_none(),
        "keys_differ": q_eve != q_alice,
    });

    // --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
    let key = rsa_keygen(&mut rng, 256);
    let padded = pad(message, key.n.bits().div_ceil(8) as usize);
    let signature = padded.modpow(&key.d, &key.n);
    let (p, p_factors, p_tries) = smooth_prime(&mut rng, &[], [&signature, &padded]);
    let (q, q_factors, q_tries) = smooth_prime(&mut rng, &p_factors, [&signature, &padded]);
    let ep = dlog_smooth(&signature, &padded, &p, &p_factors);
    let eq = dlog_smooth(&signature, &padded, &q, &q_factors);
    // p-1 and q-1 share only the factor 2.
    let (p_order, q_half) = (&p - 1u32, (&q - 1u32) >> 1);
    let e_eve = crt(&[ep, eq % &q_half], &[p_order.clone(), q_half]).0;
    let n_eve = &p * &q;
    let eve_verifies_rsa = signature.modpow(&e_eve, &n_eve) == padded;
    let d_eve = invmod(&e_eve, &(p_order * (&q - 1u32)));
    let rsa = json!({
        "alice_n": hexnum(&key.n),
        "signature": hexnum(&signature),
        "alice_verifies": signature.modpow(&BigUint::from(key.e), &key.n) == padded,
        "p": hexnum(&p), "q": hexnum(&q),
        "p_factors": p_factors, "q_factors": q_factors,
        "candidates_tried": p_tries + q_tries,
        "eve_e": hexnum(&e_eve), "eve_n": hexnum(&n_eve),
        "eve_n_larger": n_eve > key.n,
        "eve_verifies": eve_verifies_rsa,
        "eve_has_private_key": padded.modpow(&e_eve, &n_eve).modpow(&d_eve, &n_eve) == padded,
    });

    let forged = u32::from(eve_verifies_ecdsa) + u32::from(eve_verifies_rsa);
    (format!("{forged}/2"), json!({"message": MESSAGE, "ecdsa": ecdsa, "rsa": rsa}))
}
