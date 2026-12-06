//! Challenge 55 — MD4 Collisions (Wang's attack).
//!
//! Wang et al. found a pair of message differences that cancel out inside MD4, provided the
//! intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
//! forced by adjusting message words; the rest must hold by chance, so we try many messages.
use cryptopals::{hex_encode, md4, md4_compress, Rng, MD4_INIT};
use serde_json::{json, Value};

/// Where the search starts. The offset was picked in advance so that the run is short; see TYPICAL_TRIALS.
const BASE: u32 = 2_792_404;
const TYPICAL_TRIALS: u32 = 1 << 22;

const SHIFTS: [u32; 4] = [3, 7, 11, 19];
/// First-round conditions, in the paper's notation (bits counted from 1). For each of the sixteen
/// steps a1, d1, c1, b1, a2, ...: bits that must be 0, bits that must be 1, and bits that must
/// equal the same bit of the previous step's value.
const ROUND1: [[&[u32]; 3]; 16] = [
    [&[], &[], &[7]],                                        // a1
    [&[7], &[], &[8, 11]],                                   // d1
    [&[11], &[7, 8], &[26]],                                 // c1
    [&[8, 11, 26], &[7], &[]],                               // b1
    [&[26], &[8, 11], &[14]],                                // a2
    [&[14], &[26], &[19, 20, 21, 22]],                       // d2
    [&[14, 19, 20, 22], &[21], &[13, 15]],                   // c2
    [&[15, 19, 20, 21, 22], &[13, 14], &[17]],               // b2
    [&[17, 19, 20, 21], &[13, 14, 15, 22], &[23, 26]],       // a3
    [&[17, 20, 23], &[13, 14, 15, 21, 22, 26], &[30]],       // d3
    [&[20, 21, 22, 23, 26], &[17, 30], &[32]],               // c3
    [&[20, 30, 32], &[21, 22, 26], &[23]],                   // b3
    [&[23, 26, 32], &[30], &[27, 29]],                       // a4
    [&[23, 26, 30], &[27, 29, 32], &[]],                     // d4
    [&[27, 29, 30], &[23, 26], &[19]],                       // c4
    [&[19, 30], &[26, 27, 29], &[]],                         // b4
];
/// Conditions on a5, the first step of round two: (bit, required value or None for "equal to c4").
const A5: [(u32, Option<u32>); 5] = [(19, None), (26, Some(1)), (27, Some(0)), (29, Some(1)), (32, Some(1))];

type Words = [u32; 16];

fn f(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (!x & z)
}

fn g(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | (x & z) | (y & z)
}

/// The message word that makes a first-round step produce `value`: the step run backwards.
fn word_for(value: u32, shift: u32, a: u32, b: u32, c: u32, d: u32) -> u32 {
    value.rotate_right(shift).wrapping_sub(a).wrapping_sub(f(b, c, d))
}

/// Adjusts the message so every first-round condition and the a5 conditions hold.
///
/// Returns the new message words and how many first-round conditions had to be corrected.
fn massage(mut m: Words) -> (Words, u32) {
    let mut q = vec![MD4_INIT[0], MD4_INIT[3], MD4_INIT[2], MD4_INIT[1]]; // a0, d0, c0, b0: the chain in step order
    let mut fixed = 0;
    for (i, [zeros, ones, equal]) in ROUND1.into_iter().enumerate() {
        let (a, d, c, b) = (q[i], q[i + 1], q[i + 2], q[i + 3]);
        let value = a.wrapping_add(f(b, c, d)).wrapping_add(m[i]).rotate_left(SHIFTS[i % 4]);
        let mut want = value;
        for bit in zeros {
            want &= !(1 << (bit - 1));
        }
        for bit in ones {
            want |= 1 << (bit - 1);
        }
        for bit in equal {
            want = (want & !(1 << (bit - 1))) | (b & (1 << (bit - 1)));
        }
        fixed += (value ^ want).count_ones();
        m[i] = word_for(want, SHIFTS[i % 4], a, b, c, d);
        q.push(want);
    }

    // a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
    // bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
    let (mut a1, d1, c1, b1, a2) = (q[4], q[5], q[6], q[7], q[8]);
    let (a4, d4, c4, b4) = (q[16], q[17], q[18], q[19]);
    for (bit, required) in A5 {
        let a5 = a4.wrapping_add(g(b4, c4, d4)).wrapping_add(m[0]).wrapping_add(0x5A82_7999).rotate_left(3);
        let target = required.unwrap_or((c4 >> (bit - 1)) & 1);
        if (a5 >> (bit - 1)) & 1 != target {
            a1 ^= 1 << (bit - 1);
            m[0] = word_for(a1, 3, q[0], q[3], q[2], q[1]);
            m[1] = word_for(d1, 7, q[1], a1, q[3], q[2]);
            m[2] = word_for(c1, 11, q[2], d1, a1, q[3]);
            m[3] = word_for(b1, 19, q[3], c1, d1, a1);
            m[4] = word_for(a2, 3, a1, b1, c1, d1);
        }
    }
    (m, fixed)
}

/// Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16.
fn sister(mut m: Words) -> Words {
    m[1] = m[1].wrapping_add(1 << 31);
    m[2] = m[2].wrapping_add((1 << 31) - (1 << 28));
    m[12] = m[12].wrapping_sub(1 << 16);
    m
}

/// The words as a 64-byte block, little-endian.
fn pack(m: &Words) -> Vec<u8> {
    m.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// Trial number t: a pseudo-random block, massaged; returns the pair if it collides.
fn attempt(t: u32) -> Option<(Words, Words, u32)> {
    let mut rng = Rng::new(BASE + t);
    let (m, fixed) = massage(std::array::from_fn(|_| rng.u32()));
    let m2 = sister(m);
    (md4_compress(MD4_INIT, &pack(&m)) == md4_compress(MD4_INIT, &pack(&m2))).then_some((m, m2, fixed))
}

pub fn solve() -> (String, Value) {
    let (t, (m, m2, fixed)) = (0..).find_map(|t| Some((t, attempt(t)?))).unwrap();
    let (block_a, block_b) = (pack(&m), pack(&m2));
    let (hash_a, hash_b) = (md4(&block_a), md4(&block_b));
    let data = json!({
        "trials": t + 1,
        "typical_trials": TYPICAL_TRIALS,
        "conditions_round1": ROUND1.iter().flatten().map(|bits| bits.len()).sum::<usize>(),
        "conditions_fixed": fixed,
        "message_a": hex_encode(&block_a),
        "message_b": hex_encode(&block_b),
        "words_a": m,
        "words_b": m2,
        "differing_words": (0..16).filter(|&i| m[i] != m2[i]).collect::<Vec<_>>(),
        "hash_a": hex_encode(&hash_a),
        "hash_b": hex_encode(&hash_b),
        "collision": block_a != block_b && hash_a == hash_b,
    });
    (hex_encode(&hash_a), data)
}
