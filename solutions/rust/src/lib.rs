//! Shared primitives for the cryptopals solutions (Rust).
use std::collections::{HashMap, HashSet};
use std::fs;

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{One, ToPrimitive, Zero};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Non-printable byte.
const PENALTY: i64 = -200;

/// English letter frequencies in per mille; the space is the most frequent character.
fn byte_score(b: u8) -> i64 {
    if b != b'\n' && !(32..=126).contains(&b) {
        return PENALTY;
    }
    match b.to_ascii_lowercase() {
        b'a' => 82, b'b' => 15, b'c' => 28, b'd' => 43, b'e' => 127, b'f' => 22,
        b'g' => 20, b'h' => 61, b'i' => 70, b'j' => 2, b'k' => 8, b'l' => 40,
        b'm' => 24, b'n' => 67, b'o' => 75, b'p' => 19, b'q' => 1, b'r' => 60,
        b's' => 63, b't' => 91, b'u' => 28, b'v' => 10, b'w' => 24, b'x' => 2,
        b'y' => 20, b'z' => 1, b' ' => 130,
        _ => 0,
    }
}

/// Integer measure of how English-like the data is, identical in every language.
pub fn score(data: &[u8]) -> i64 {
    data.iter().map(|&b| byte_score(b)).sum()
}

pub fn xor_single(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|b| b ^ key).collect()
}

pub fn xor_repeat(data: &[u8], key: &[u8]) -> Vec<u8> {
    data.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k).collect()
}

/// Best single-byte key: (key, score). On a tie the smaller key wins.
pub fn best_single(data: &[u8]) -> (u8, i64) {
    let mut best = (0, score(data));
    for key in 1..=255 {
        let s = score(&xor_single(data, key));
        if s > best.1 {
            best = (key, s);
        }
    }
    best
}

pub fn hamming(a: &[u8], b: &[u8]) -> u32 {
    a.iter().zip(b).map(|(x, y)| (x ^ y).count_ones()).sum()
}

pub fn hex_encode(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(hex: &str) -> Vec<u8> {
    let digit = |c: u8| (c as char).to_digit(16).expect("invalid hex digit") as u8;
    hex.as_bytes().chunks(2).map(|pair| digit(pair[0]) << 4 | digit(pair[1])).collect()
}

/// Base64 decoder: whitespace and '=' padding are skipped.
pub fn base64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = acc << 6 | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Non-empty lines of a file, trimmed.
pub fn read_lines(path: &str) -> Vec<String> {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines().map(str::trim).filter(|line| !line.is_empty()).map(String::from).collect()
}

pub fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// Appends N bytes of value N so the length becomes a multiple of size (a full block if already aligned).
pub fn pkcs7_pad(data: &[u8], size: usize) -> Vec<u8> {
    let n = size - data.len() % size;
    [data, &vec![n as u8; n]].concat()
}

/// Strips PKCS#7 padding of 16-byte blocks; the error says why the padding is malformed.
pub fn pkcs7_unpad(data: &[u8]) -> Result<&[u8], &'static str> {
    if data.is_empty() || data.len() % 16 != 0 {
        return Err("bad_length");
    }
    let n = data[data.len() - 1] as usize;
    if n == 0 || n > 16 {
        return Err("bad_value");
    }
    let (rest, padding) = data.split_at(data.len() - n);
    if padding.iter().any(|&b| b as usize != n) {
        return Err("mismatch");
    }
    Ok(rest)
}

/// 16-byte blocks; the last one may be shorter.
pub fn blocks(data: &[u8]) -> Vec<&[u8]> {
    data.chunks(16).collect()
}

/// The blocks as hex strings, the way the traces show them.
pub fn hex_blocks(data: &[u8]) -> Vec<String> {
    data.chunks(16).map(hex_encode).collect()
}

/// Number of 16-byte blocks that duplicate an earlier block.
pub fn count_repeats(data: &[u8]) -> usize {
    let blocks = blocks(data);
    blocks.len() - blocks.iter().collect::<HashSet<_>>().len()
}

// AES-128: the `aes` crate only provides the single-block transform, the modes are ours.

pub fn aes_key(key: &[u8]) -> Aes128 {
    Aes128::new(GenericArray::from_slice(key))
}

pub fn encrypt_block(cipher: &Aes128, block: &[u8]) -> Vec<u8> {
    let mut out = block.to_vec();
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut out));
    out
}

pub fn decrypt_block(cipher: &Aes128, block: &[u8]) -> Vec<u8> {
    let mut out = block.to_vec();
    cipher.decrypt_block(GenericArray::from_mut_slice(&mut out));
    out
}

pub fn ecb_encrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = aes_key(key);
    data.chunks(16).flat_map(|block| encrypt_block(&cipher, block)).collect()
}

pub fn ecb_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = aes_key(key);
    data.chunks(16).flat_map(|block| decrypt_block(&cipher, block)).collect()
}

/// CBC: each plaintext block is XORed with the previous ciphertext block before encryption.
pub fn cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = aes_key(key);
    let mut out = Vec::with_capacity(data.len());
    let mut prev = iv.to_vec();
    for block in data.chunks(16) {
        prev = encrypt_block(&cipher, &xor(block, &prev));
        out.extend_from_slice(&prev);
    }
    out
}

pub fn cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = aes_key(key);
    let mut out = Vec::with_capacity(data.len());
    let mut prev = iv;
    for block in data.chunks(16) {
        out.extend(xor(&decrypt_block(&cipher, block), prev));
        prev = block;
    }
    out
}

/// xorshift32: deterministic "randomness", so every language produces the same trace.
///
/// The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
pub struct Rng(u32);

impl Rng {
    pub fn new(seed: u32) -> Self {
        Rng(match seed ^ 0x9E37_79B9 {
            0 => 1,
            x => x,
        })
    }

    pub fn u32(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    /// Uniform-ish integer in [lo, hi].
    pub fn randint(&mut self, lo: u32, hi: u32) -> u32 {
        lo + self.u32() % (hi - lo + 1)
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.u32() >> 16) as u8).collect()
    }
}

/// CTR counter block: 64-bit little-endian nonce || 64-bit little-endian block number.
pub fn counter_block(nonce: u64, block: u64) -> Vec<u8> {
    [nonce.to_le_bytes(), block.to_le_bytes()].concat()
}

/// CTR: encrypt a running counter and XOR the result with the data. The same call decrypts.
pub fn ctr(key: &[u8], nonce: u64, data: &[u8]) -> Vec<u8> {
    let cipher = aes_key(key);
    data.chunks(16)
        .enumerate()
        .flat_map(|(i, block)| xor(block, &encrypt_block(&cipher, &counter_block(nonce, i as u64))))
        .collect()
}

/// How often each letter starts an English word, in per mille. Used for the first column of a text.
fn first_freq(letter: u8) -> i64 {
    match letter {
        b't' => 160, b'a' => 117, b'o' => 76, b'i' => 73, b's' => 67, b'w' => 55, b'c' => 52,
        b'b' => 44, b'p' => 43, b'h' => 42, b'f' => 40, b'm' => 38, b'd' => 32, b'r' => 28,
        b'e' => 28, b'l' => 24, b'n' => 23, b'g' => 16, b'u' => 12, b'k' => 9, b'v' => 8,
        b'y' => 8, b'j' => 5, b'q' => 2, b'x' => 1, b'z' => 1,
        _ => 0,
    }
}

/// Score for bytes that each start a line: capital letters, weighted by word-initial frequency.
///
/// XORing with 0x20 swaps the case of every letter, so a column made only of letters has two
/// equally good keys under score(). Expecting capitals at the start of a line breaks the tie.
pub fn score_first(data: &[u8]) -> i64 {
    data.iter()
        .map(|&b| match b {
            b'A'..=b'Z' => first_freq(b.to_ascii_lowercase()),
            b'a'..=b'z' => first_freq(b) / 2,
            _ => byte_score(b),
        })
        .sum()
}

/// Best keystream byte for one column of same-keystream ciphertexts. Ties go to the smaller key.
pub fn best_column_key(column: &[u8], first: bool) -> u8 {
    let rate = if first { score_first } else { score };
    let mut best = (0, rate(column));
    for key in 1..=255 {
        let s = rate(&xor_single(column, key));
        if s > best.1 {
            best = (key, s);
        }
    }
    best.0
}

/// One base64-encoded byte string per non-empty line of a file.
pub fn read_base64_lines(path: &str) -> Vec<Vec<u8>> {
    read_lines(path).iter().map(|line| base64_decode(line)).collect()
}

/// Latin-1 decoding: every byte becomes the char with the same code point.
pub fn latin1(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

// MT19937 (32-bit Mersenne Twister), written from the reference pseudocode.

pub const MT_N: usize = 624;
const MT_M: usize = 397;

/// The four tempering steps, returned one by one so they can be shown.
pub fn temper_stages(y: u32) -> [u32; 4] {
    let y1 = y ^ (y >> 11);
    let y2 = y1 ^ ((y1 << 7) & 0x9D2C_5680);
    let y3 = y2 ^ ((y2 << 15) & 0xEFC6_0000);
    let y4 = y3 ^ (y3 >> 18);
    [y1, y2, y3, y4]
}

pub fn temper(y: u32) -> u32 {
    temper_stages(y)[3]
}

/// Inverts the tempering steps in reverse order; returns each intermediate value.
pub fn untemper_stages(y: u32) -> [u32; 4] {
    let y3 = y ^ (y >> 18); // a shift by >= 16 undoes itself in one step
    let y2 = y3 ^ ((y3 << 15) & 0xEFC6_0000); // same for a left shift by 15 with this mask
    let mut y1 = y2;
    for _ in 0..4 {
        y1 = y2 ^ ((y1 << 7) & 0x9D2C_5680); // a 7-bit shift needs 32/7 rounds to propagate
    }
    let mut y0 = y1;
    for _ in 0..2 {
        y0 = y1 ^ (y0 >> 11); // an 11-bit shift needs 32/11 rounds
    }
    [y3, y2, y1, y0]
}

pub fn untemper(y: u32) -> u32 {
    untemper_stages(y)[3]
}

pub struct Mt19937 {
    pub state: Vec<u32>,
    index: usize,
}

impl Mt19937 {
    pub fn new(seed: u32) -> Self {
        let mut state = vec![seed];
        for i in 1..MT_N {
            let prev = state[i - 1];
            state.push(1_812_433_253u32.wrapping_mul(prev ^ (prev >> 30)).wrapping_add(i as u32));
        }
        Mt19937 { state, index: MT_N }
    }

    /// A generator that continues from a full 624-word state (used to clone one).
    pub fn from_state(state: Vec<u32>) -> Self {
        Mt19937 { state, index: MT_N }
    }

    fn twist(&mut self) {
        let mt = &mut self.state;
        for i in 0..MT_N {
            let y = (mt[i] & 0x8000_0000) | (mt[(i + 1) % MT_N] & 0x7FFF_FFFF);
            mt[i] = mt[(i + MT_M) % MT_N] ^ (y >> 1) ^ if y & 1 == 1 { 0x9908_B0DF } else { 0 };
        }
        self.index = 0;
    }

    /// Next state word before tempering.
    pub fn raw(&mut self) -> u32 {
        if self.index >= MT_N {
            self.twist();
        }
        self.index += 1;
        self.state[self.index - 1]
    }

    pub fn next_u32(&mut self) -> u32 {
        temper(self.raw())
    }
}

/// n keystream bytes: each 32-bit output contributes 4 bytes, least significant first.
pub fn mt_keystream(seed: u32, n: usize) -> Vec<u8> {
    let mut gen = Mt19937::new(seed);
    let mut out = Vec::with_capacity(n + 3);
    while out.len() < n {
        out.extend(gen.next_u32().to_le_bytes());
    }
    out.truncate(n);
    out
}

pub fn mt_crypt(seed: u32, data: &[u8]) -> Vec<u8> {
    xor(data, &mt_keystream(seed, data.len()))
}

// SHA-1, MD4 and HMAC, written from the specifications. Both hash functions can be resumed from
// a given internal state, which is what a length-extension attack needs.

pub const SHA1_INIT: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
pub const MD4_INIT: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];

/// Merkle–Damgård padding for a message of total_len bytes: 0x80, zeros, 64-bit bit length.
pub fn md_padding(total_len: usize, big_endian: bool) -> Vec<u8> {
    let zeros = (119 - total_len % 64) % 64;
    let bits = total_len as u64 * 8;
    let mut out = vec![0x80];
    out.resize(1 + zeros, 0);
    out.extend(if big_endian { bits.to_be_bytes() } else { bits.to_le_bytes() });
    out
}

fn sha1_compress(state: [u32; 5], block: &[u8]) -> [u32; 5] {
    let mut w = [0u32; 80];
    for (i, word) in block.chunks(4).enumerate() {
        w[i] = u32::from_be_bytes(word.try_into().unwrap());
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = state;
    for (i, &word) in w.iter().enumerate() {
        let (f, k): (u32, u32) = match i / 20 {
            0 => ((b & c) | (!b & d), 0x5A82_7999),
            1 => (b ^ c ^ d, 0x6ED9_EBA1),
            2 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
            _ => (b ^ c ^ d, 0xCA62_C1D6),
        };
        let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(word);
        (a, b, c, d, e) = (t, a, b.rotate_left(30), c, d);
    }
    let sum = [a, b, c, d, e];
    std::array::from_fn(|i| state[i].wrapping_add(sum[i]))
}

/// SHA-1 that continues a hash which already absorbed prior_len bytes and reached `state`.
pub fn sha1_from(data: &[u8], state: [u32; 5], prior_len: usize) -> Vec<u8> {
    let padded = [data, &md_padding(prior_len + data.len(), true)].concat();
    let state = padded.chunks(64).fold(state, sha1_compress);
    state.iter().flat_map(|word| word.to_be_bytes()).collect()
}

pub fn sha1(data: &[u8]) -> Vec<u8> {
    sha1_from(data, SHA1_INIT, 0)
}

pub fn md4_compress(state: [u32; 4], block: &[u8]) -> [u32; 4] {
    let x: Vec<u32> = block.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
    // One row per round: mixing function, message word order, shifts, additive constant.
    type Round = (fn(u32, u32, u32) -> u32, [usize; 16], [u32; 4], u32);
    let rounds: [Round; 3] = [
        (|b, c, d| (b & c) | (!b & d),
         [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], [3, 7, 11, 19], 0),
        (|b, c, d| (b & c) | (b & d) | (c & d),
         [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15], [3, 5, 9, 13], 0x5A82_7999),
        (|b, c, d| b ^ c ^ d,
         [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15], [3, 9, 11, 15], 0x6ED9_EBA1),
    ];
    let [mut a, mut b, mut c, mut d] = state;
    for (f, order, shifts, add) in rounds {
        let step = |a: u32, b, c, d, i: usize, s| {
            a.wrapping_add(f(b, c, d)).wrapping_add(x[order[i]]).wrapping_add(add).rotate_left(s)
        };
        for i in (0..16).step_by(4) {
            a = step(a, b, c, d, i, shifts[0]);
            d = step(d, a, b, c, i + 1, shifts[1]);
            c = step(c, d, a, b, i + 2, shifts[2]);
            b = step(b, c, d, a, i + 3, shifts[3]);
        }
    }
    let sum = [a, b, c, d];
    std::array::from_fn(|i| state[i].wrapping_add(sum[i]))
}

/// MD4 that continues a hash which already absorbed prior_len bytes and reached `state`.
pub fn md4_from(data: &[u8], state: [u32; 4], prior_len: usize) -> Vec<u8> {
    let padded = [data, &md_padding(prior_len + data.len(), false)].concat();
    let state = padded.chunks(64).fold(state, md4_compress);
    state.iter().flat_map(|word| word.to_le_bytes()).collect()
}

pub fn md4(data: &[u8]) -> Vec<u8> {
    md4_from(data, MD4_INIT, 0)
}

pub fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut key = if key.len() > 64 { sha1(key) } else { key.to_vec() };
    key.resize(64, 0);
    let inner = sha1(&[&xor_single(&key, 0x36), message].concat());
    sha1(&[xor_single(&key, 0x5C), inner].concat())
}

// A simulated server with a timing leak, shared by challenges 31 and 32.
//
// Instead of a real web server and real sleeping, the server reports how long the request "took"
// on a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code
// is the same as against a real server, but the run is instant and identical in every language.

/// Fixed cost of a request, microseconds.
const BASE_US: u64 = 1000;
/// Network and scheduling noise: uniform 0..=JITTER_US.
pub const JITTER_US: u32 = 2000;

pub struct TimingServer {
    rng: Rng,
    delay_us: u64,
    /// The valid signature, never sent to the client.
    pub expected: Vec<u8>,
    pub requests: u64,
    /// Total virtual time spent waiting for answers.
    pub clock_us: u64,
}

impl TimingServer {
    pub fn new(seed: u32, delay_us: u64, file: &[u8]) -> Self {
        let mut rng = Rng::new(seed);
        let expected = hmac_sha1(&rng.bytes(16), file);
        TimingServer { rng, delay_us, expected, requests: 0, clock_us: 0 }
    }

    /// Returns (HTTP 200?, elapsed microseconds). The comparison stops at the first wrong byte.
    pub fn request(&mut self, signature: &[u8]) -> (bool, u64) {
        self.requests += 1;
        let mut elapsed = BASE_US + u64::from(self.rng.randint(0, JITTER_US));
        let mut ok = true;
        for (a, b) in self.expected.iter().zip(signature) {
            elapsed += self.delay_us; // the "sleep" after each byte comparison
            if a != b {
                ok = false;
                break;
            }
        }
        self.clock_us += elapsed;
        (ok, elapsed)
    }
}

/// Recovers the signature byte by byte: the right byte makes the request slower.
///
/// Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
/// says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
pub fn timing_attack(server: &mut TimingServer, rounds: u32) -> (Vec<u8>, Vec<Value>) {
    let mut known = vec![0u8; 20];
    let mut steps = Vec::new();
    for pos in 0..20 {
        let (mut totals, mut accepted) = (Vec::with_capacity(256), None);
        for guess in 0..=255u8 {
            known[pos] = guess;
            let mut total = 0;
            for _ in 0..rounds {
                let (ok, elapsed) = server.request(&known);
                total += elapsed;
                if ok && accepted.is_none() {
                    accepted = Some(guess);
                }
            }
            totals.push(total);
        }
        // Slowest total; ties go to the smaller byte. An accepted signature overrides timing.
        let slowest = (1..=255u8).fold(0, |best, g| {
            if totals[g as usize] > totals[best as usize] { g } else { best }
        });
        let best = accepted.unwrap_or(slowest);
        let total = totals[best as usize];
        let runner_up = (0..=255u8).filter(|&g| g != best).map(|g| totals[g as usize]).max().unwrap();
        known[pos] = best;
        steps.push(json!({
            "pos": pos, "byte": best, "total_us": total,
            "margin_us": total as i64 - runner_up as i64, "totals": totals,
        }));
    }
    (known, steps)
}

// Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA.

pub const NIST_G: u32 = 2;
const SMALL_PRIMES: [u32; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];

/// The 1536-bit MODP group from RFC 3526, as given in challenge 33.
pub fn nist_p() -> BigUint {
    const HEX: &str = "\
        ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd\
        ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed\
        ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f\
        83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff";
    BigUint::parse_bytes(HEX.as_bytes(), 16).unwrap()
}

/// Minimal big-endian bytes; zero is the empty string.
pub fn to_bytes(n: &BigUint) -> Vec<u8> {
    if n.is_zero() { Vec::new() } else { n.to_bytes_be() }
}

pub fn from_bytes(data: &[u8]) -> BigUint {
    BigUint::from_bytes_be(data)
}

/// Numbers travel through the trace as lowercase hex strings without a prefix.
pub fn hexnum(n: &BigUint) -> String {
    format!("{n:x}")
}

/// A reproducible "random" number in [0, n): enough bytes from the generator, reduced mod n.
pub fn rand_below(rng: &mut Rng, n: &BigUint) -> BigUint {
    from_bytes(&rng.bytes(n.bits().div_ceil(8) as usize)) % n
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut key = if key.len() > 64 { sha256(key) } else { key.to_vec() };
    key.resize(64, 0);
    let inner = sha256(&[&xor_single(&key, 0x36), message].concat());
    sha256(&[xor_single(&key, 0x5C), inner].concat())
}

/// Extended Euclid: returns (g, x, y) with a*x + b*y = g = gcd(a, b).
pub fn egcd(a: &BigInt, b: &BigInt) -> (BigInt, BigInt, BigInt) {
    let (mut a, mut b) = (a.clone(), b.clone());
    let (mut x0, mut y0, mut x1, mut y1) = (BigInt::one(), BigInt::zero(), BigInt::zero(), BigInt::one());
    while !b.is_zero() {
        let q = &a / &b;
        (a, b) = (b.clone(), a - &q * &b);
        (x0, x1) = (x1.clone(), x0 - &q * &x1);
        (y0, y1) = (y1.clone(), y0 - &q * &y1);
    }
    (a, x0, y0)
}

/// The multiplicative inverse of a modulo m; panics if it does not exist.
pub fn invmod(a: &BigUint, m: &BigUint) -> BigUint {
    let (a, m) = (BigInt::from(a % m), BigInt::from(m.clone()));
    let (g, x, _) = egcd(&a, &m);
    assert!(g.is_one(), "no inverse");
    // Rust's % keeps the sign of the dividend, so shift a negative remainder up.
    ((x % &m + &m) % &m).to_biguint().unwrap()
}

/// Miller–Rabin with twelve fixed bases, so every language agrees on the answer.
pub fn is_probable_prime(n: &BigUint) -> bool {
    if n < &BigUint::from(2u32) {
        return false;
    }
    for p in SMALL_PRIMES {
        if (n % p).is_zero() {
            return *n == BigUint::from(p);
        }
    }
    let last = n - 1u32;
    let r = last.trailing_zeros().unwrap();
    let d = &last >> r;
    'bases: for a in SMALL_PRIMES {
        let mut x = BigUint::from(a).modpow(&d, n);
        if x.is_one() || x == last {
            continue;
        }
        for _ in 1..r {
            x = &x * &x % n;
            if x == last {
                continue 'bases;
            }
        }
        return false;
    }
    true
}

/// A prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1.
pub fn gen_prime(rng: &mut Rng, bits: u64) -> BigUint {
    let mut n = from_bytes(&rng.bytes(bits as usize / 8)) | BigUint::one() << (bits - 1) | BigUint::one();
    while &n % 3u32 != BigUint::from(2u32) || !is_probable_prime(&n) {
        n += 2u32;
    }
    n
}

pub struct RsaKey {
    pub p: BigUint,
    pub q: BigUint,
    pub n: BigUint,
    pub e: u32,
    pub d: BigUint,
}

/// RSA key with e = 3 from two `bits`-bit primes.
pub fn rsa_keygen(rng: &mut Rng, bits: u64) -> RsaKey {
    let (p, q) = (gen_prime(rng, bits), gen_prime(rng, bits));
    let (n, et) = (&p * &q, (&p - 1u32) * (&q - 1u32));
    let d = invmod(&BigUint::from(3u32), &et);
    RsaKey { p, q, n, e: 3, d }
}

/// Integer cube root (floor) by binary search.
pub fn icbrt(n: &BigUint) -> BigUint {
    let (mut lo, mut hi) = (BigUint::zero(), BigUint::one() << ((n.bits() + 2) / 3 + 1));
    while lo < hi {
        let mid: BigUint = (&lo + &hi + 1u32) / 2u32;
        if mid.pow(3) <= *n {
            lo = mid;
        } else {
            hi = mid - 1u32;
        }
    }
    lo
}

/// (a - b) mod m for unsigned numbers, where a plain subtraction could go below zero.
pub fn sub_mod(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    (a % m + m - b % m) % m
}

/// c^d mod n computed through the two prime factors (CRT), about four times faster.
pub fn rsa_decrypt(key: &RsaKey, c: &BigUint) -> BigUint {
    let (p, q) = (&key.p, &key.q);
    let mp = (c % p).modpow(&(&key.d % (p - 1u32)), p);
    let mq = (c % q).modpow(&(&key.d % (q - 1u32)), q);
    (q * (sub_mod(&mp, &mq, p) * invmod(q, p) % p) + mq) % &key.n
}

/// Division rounded towards minus infinity; Rust's / rounds towards zero.
pub fn floor_div(a: &BigInt, b: &BigInt) -> BigInt {
    let q = a / b;
    // A remainder whose sign differs from the divisor's means the true quotient was rounded up.
    if (a % b).sign() * b.sign() == Sign::Minus { q - 1 } else { q }
}

/// Division rounded towards plus infinity.
pub fn ceil_div(a: &BigInt, b: &BigInt) -> BigInt {
    -floor_div(&-a, b)
}

/// The number as exactly `size` big-endian bytes, zero-padded on the left.
pub fn to_block(n: &BigUint, size: usize) -> Vec<u8> {
    let bytes = to_bytes(n);
    [vec![0; size.saturating_sub(bytes.len())], bytes].concat()
}

// A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.
//
// Nothing goes over a network: the parties are objects and the attacker sits between their calls.

fn session_key(s: &BigUint) -> Vec<u8> {
    sha1(&to_bytes(s))[..16].to_vec()
}

/// AES-CBC under the key derived from s, with a fresh IV appended.
pub fn seal(rng: &mut Rng, s: &BigUint, message: &[u8]) -> Vec<u8> {
    let iv = rng.bytes(16);
    [cbc_encrypt(&session_key(s), &iv, &pkcs7_pad(message, 16)), iv].concat()
}

/// Decrypts a packet; fails if the key is wrong (the padding will be invalid).
pub fn open_sealed(s: &BigUint, packet: &[u8]) -> Result<Vec<u8>, &'static str> {
    let (body, iv) = packet.split_at(packet.len() - 16);
    pkcs7_unpad(&cbc_decrypt(&session_key(s), iv, body)).map(<[u8]>::to_vec)
}

/// One side of the exchange; all parties draw from the same generator.
#[derive(Default)]
pub struct Party {
    p: BigUint,
    secret: BigUint,
    pub s: BigUint,
}

impl Party {
    pub fn keygen(&mut self, rng: &mut Rng, p: &BigUint, g: &BigUint) -> BigUint {
        self.p = p.clone();
        self.secret = rand_below(rng, p);
        g.modpow(&self.secret, p)
    }

    pub fn finish(&mut self, other_public: &BigUint) {
        self.s = other_public.modpow(&self.secret, &self.p);
    }
}

// Secure Remote Password (SRP), shared by challenges 36 and 37.
//
// Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
// digest as a big-endian number. The group is N = nist_p(), g = NIST_G.

const SRP_K: u32 = 3;

pub fn hash_int(parts: &[&[u8]]) -> BigUint {
    from_bytes(&sha256(&parts.concat()))
}

pub fn dec(n: &BigUint) -> Vec<u8> {
    n.to_string().into_bytes()
}

/// Stores a salt and a verifier v = g^x, never the password.
#[derive(Default)]
pub struct SrpServer {
    n: BigUint,
    salt: Vec<u8>,
    pub v: BigUint,
    big_a: BigUint,
    b: BigUint,
    big_b: BigUint,
    pub s: BigUint,
}

impl SrpServer {
    pub fn new(rng: &mut Rng, password: &[u8]) -> Self {
        let n = nist_p();
        let salt = rng.bytes(16);
        let v = BigUint::from(NIST_G).modpow(&hash_int(&[&salt, password]), &n);
        SrpServer { n, salt, v, ..Default::default() }
    }

    /// Receives A, answers with the salt and B = k*v + g^b.
    pub fn hello(&mut self, rng: &mut Rng, big_a: &BigUint) -> (Vec<u8>, BigUint) {
        self.big_a = big_a.clone();
        self.b = rand_below(rng, &self.n);
        self.big_b = (SRP_K * &self.v + BigUint::from(NIST_G).modpow(&self.b, &self.n)) % &self.n;
        (self.salt.clone(), self.big_b.clone())
    }

    pub fn check(&mut self, proof: &[u8]) -> bool {
        let u = hash_int(&[&dec(&self.big_a), &dec(&self.big_b)]);
        self.s = (&self.big_a * self.v.modpow(&u, &self.n)).modpow(&self.b, &self.n);
        hmac_sha256(&sha256(&dec(&self.s)), &self.salt) == proof
    }
}

/// The honest client's side: returns the HMAC it sends and the secret S it computed.
pub fn client_proof(
    salt: &[u8], password: &[u8], a: &BigUint, big_a: &BigUint, big_b: &BigUint,
) -> (Vec<u8>, BigUint) {
    let n = nist_p();
    let u = hash_int(&[&dec(big_a), &dec(big_b)]);
    let x = hash_int(&[salt, password]);
    // B - k*g^x may be negative; adding k*N first keeps the base non-negative modulo N.
    let base = (big_b + SRP_K * &n - SRP_K * BigUint::from(NIST_G).modpow(&x, &n)) % &n;
    let s = base.modpow(&(a + u * x), &n);
    (hmac_sha256(&sha256(&dec(&s)), salt), s)
}

// DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43.

pub struct Dsa {
    pub p: BigUint,
    pub q: BigUint,
    /// Public so that challenge 45 can tamper with it.
    pub g: BigUint,
}

impl Dsa {
    pub fn new() -> Self {
        const P: &str = "\
            800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76\
            c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232\
            c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1";
        const Q: &str = "f4f47f05794b256174bba6e9b396a7707e563c5b";
        const G: &str = "\
            5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389\
            b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88\
            7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291";
        let hex = |text: &str| BigUint::parse_bytes(text.as_bytes(), 16).unwrap();
        Dsa { p: hex(P), q: hex(Q), g: hex(G) }
    }

    /// The public key y = g^x mod p.
    pub fn public_key(&self, x: &BigUint) -> BigUint {
        self.g.modpow(x, &self.p)
    }

    /// Signs the hash h with private key x and nonce k. strict = false skips the r != 0 check.
    pub fn sign(&self, x: &BigUint, h: &BigUint, k: &BigUint, strict: bool) -> (BigUint, BigUint) {
        let r = self.g.modpow(k, &self.p) % &self.q;
        let s = invmod(k, &self.q) * (h + x * &r) % &self.q;
        assert!(!strict || !(r.is_zero() || s.is_zero()), "unusable nonce");
        (r, s)
    }

    /// strict = false models an implementation that forgets to check 0 < r < q.
    pub fn verify(&self, y: &BigUint, h: &BigUint, r: &BigUint, s: &BigUint, strict: bool) -> bool {
        let in_range = |v: &BigUint| !v.is_zero() && v < &self.q;
        if strict && !(in_range(r) && in_range(s)) {
            return false;
        }
        let w = invmod(s, &self.q);
        let (u1, u2) = (h * &w % &self.q, r * &w % &self.q);
        self.g.modpow(&u1, &self.p) * y.modpow(&u2, &self.p) % &self.p % &self.q == *r
    }

    /// x = (s*k - h) / r mod q: knowing one nonce gives away the private key.
    pub fn key_from_nonce(&self, h: &BigUint, r: &BigUint, s: &BigUint, k: &BigUint) -> BigUint {
        sub_mod(&(s * k), h, &self.q) * invmod(r, &self.q) % &self.q
    }
}

impl Default for Dsa {
    fn default() -> Self {
        Self::new()
    }
}

/// The SHA-1 of the message as a number, which is what DSA signs.
pub fn dsa_digest(message: &[u8]) -> BigUint {
    from_bytes(&sha1(message))
}

/// SHA-1 of the key written as lowercase hex text, as the challenge defines it.
pub fn fingerprint(x: &BigUint) -> String {
    hex_encode(&sha1(hexnum(x).as_bytes()))
}

// Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48.

/// 00 02 <non-zero random bytes> 00 <message>, `size` bytes in total.
pub fn pkcs1_pad(rng: &mut Rng, message: &[u8], size: usize) -> Vec<u8> {
    let mut filler = Vec::new();
    while filler.len() < size - 3 - message.len() {
        let b = rng.bytes(1)[0];
        if b != 0 {
            filler.push(b);
        }
    }
    [&[0, 2], &filler[..], &[0], message].concat()
}

/// Returns the padded plaintext as a number and one trace entry per round.
///
/// `conforming` is the server's leak: does the decryption of this ciphertext start with 00 02?
/// The interval arithmetic is signed and relies on flooring and ceiling division.
pub fn bb98_attack(
    n: &BigUint, e: u32, c: &BigUint, mut conforming: impl FnMut(&BigUint) -> bool,
) -> (BigUint, Vec<Value>) {
    let e = BigUint::from(e);
    let mut works = |s: &BigInt| conforming(&(c * s.magnitude().modpow(&e, n) % n));
    let n = &BigInt::from(n.clone());
    let b = BigInt::one() << (8 * (n.bits().div_ceil(8) - 2));
    let (b2, b3) = (&b * 2u32, &b * 3u32);
    let mut intervals = vec![(b2.clone(), &b3 - 1)];
    let mut steps = Vec::new();
    let (mut s, mut round) = (BigInt::zero(), 1);

    loop {
        let phase = if round == 1 {
            // Step 2a: the first multiplier, from n / 3B up.
            s = ceil_div(n, &b3);
            while !works(&s) {
                s += 1;
            }
            "2a"
        } else if intervals.len() > 1 {
            // Step 2b: several intervals left, keep counting up.
            s += 1;
            while !works(&s) {
                s += 1;
            }
            "2b"
        } else {
            // Step 2c: one interval, jump straight to good candidates.
            let (lo, hi) = &intervals[0];
            let mut r = ceil_div(&((hi * &s - &b2) * 2), n);
            loop {
                s = ceil_div(&(&b2 + &r * n), hi);
                let last = floor_div(&(&b3 - 1 + &r * n), lo);
                while s <= last && !works(&s) {
                    s += 1;
                }
                if s <= last {
                    break;
                }
                r += 1;
            }
            "2c"
        };

        // Step 3: every interval is narrowed by what the new multiplier tells us.
        let mut merged = Vec::new();
        for (lo, hi) in &intervals {
            let mut r = ceil_div(&(lo * &s - &b3 + 1), n);
            let r_max = floor_div(&(hi * &s - &b2), n);
            while r <= r_max {
                let new_lo = ceil_div(&(&b2 + &r * n), &s).max(lo.clone());
                let new_hi = floor_div(&(&b3 - 1 + &r * n), &s).min(hi.clone());
                if new_lo <= new_hi {
                    merged.push((new_lo, new_hi));
                }
                r += 1;
            }
        }
        merged.sort();
        intervals.clear();
        for (lo, hi) in merged {
            // Union of overlapping intervals.
            match intervals.last_mut() {
                Some(last) if lo <= &last.1 + 1 => last.1 = hi.max(last.1.clone()),
                _ => intervals.push((lo, hi)),
            }
        }

        let width: BigInt = intervals.iter().map(|(lo, hi)| hi - lo).sum();
        steps.push(json!({
            "round": round, "phase": phase, "s_bits": s.bits(),
            "intervals": intervals.len(), "width_bits": width.bits(),
        }));
        if let [(lo, hi)] = &intervals[..] {
            if lo == hi {
                return (lo.magnitude().clone(), steps);
            }
        }
        round += 1;
    }
}

/// Generates a key, pads and encrypts the message, then recovers it through the padding oracle.
pub fn bb98_run(seed: u32, prime_bits: u64, message: &[u8]) -> (String, Value) {
    let mut rng = Rng::new(seed);
    let key = rsa_keygen(&mut rng, prime_bits);
    let size = key.n.bits().div_ceil(8) as usize;
    let padded = pkcs1_pad(&mut rng, message, size);
    let c = from_bytes(&padded).modpow(&BigUint::from(key.e), &key.n);

    // The oracle accepts plaintexts in [2B, 3B) and counts the queries.
    let (low, high) = (BigUint::from(2u32) << (8 * (size - 2)), BigUint::from(3u32) << (8 * (size - 2)));
    let mut queries = 0u64;
    let (m, steps) = bb98_attack(&key.n, key.e, &c, |c| {
        queries += 1;
        (&low..&high).contains(&&rsa_decrypt(&key, c))
    });

    let block = to_block(&m, size);
    let unpadded = &block[2 + block[2..].iter().position(|&b| b == 0).unwrap() + 1..];
    let text = String::from_utf8(unpadded.to_vec()).unwrap();
    let data = json!({
        "modulus_bits": key.n.bits(),
        "padded": hex_encode(&padded),
        "rounds": steps.len(),
        "queries": queries,
        "max_intervals": steps.iter().filter_map(|step| step["intervals"].as_u64()).max(),
        "steps": steps,
        "recovered_block": hex_encode(&block),
        "message": text,
        "correct": block == padded,
    });
    (text, data)
}

// A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.
//
// The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
// Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).

/// The hash for one state width; `calls` counts how many times the compression function ran.
pub struct MdHash {
    pub bits: u32,
    pub calls: u64,
}

/// The i-th candidate message block: just the counter as 16 bytes.
pub fn md_block(i: u64) -> [u8; 16] {
    u128::from(i).to_be_bytes()
}

impl MdHash {
    pub fn new(bits: u32) -> Self {
        MdHash { bits, calls: 0 }
    }

    pub fn compress(&mut self, h: u32, block: &[u8]) -> u32 {
        self.calls += 1;
        let key = (u128::from(h) << 96).to_be_bytes(); // h as 4 big-endian bytes, then 12 zeros
        let out = encrypt_block(&aes_key(&key), block);
        u32::from_be_bytes(out[..4].try_into().unwrap()) >> (32 - self.bits)
    }

    /// Runs whole 16-byte blocks through the compression function, without the final padding.
    pub fn absorb(&mut self, h: u32, data: &[u8]) -> u32 {
        data.chunks(16).fold(h, |h, block| self.compress(h, block))
    }

    /// The padding block carries the message length — the Merkle–Damgård strengthening.
    pub fn finish(&mut self, h: u32, total_len: usize) -> u32 {
        self.compress(h, &md_block(total_len as u64))
    }

    pub fn hash(&mut self, data: &[u8], h: u32) -> u32 {
        let state = self.absorb(h, data);
        self.finish(state, data.len())
    }

    /// Finds block numbers a, b with C(h1, block(a)) == C(h2, block(b)).
    ///
    /// Returns (a, b, common output, candidates tried). With h1 == h2 it finds two different blocks.
    pub fn collide(&mut self, h1: u32, h2: u32) -> (u64, u64, u32, u64) {
        let (mut seen1, mut seen2) = (HashMap::new(), HashMap::new());
        let mut t = 0;
        loop {
            let x = self.compress(h1, &md_block(t));
            if h1 == h2 {
                if let Some(first) = seen1.insert(x, t) {
                    return (first, t, x, t + 1);
                }
            } else {
                let y = self.compress(h2, &md_block(t));
                seen1.entry(x).or_insert(t);
                seen2.entry(y).or_insert(t);
                if let Some(&b) = seen2.get(&x) {
                    return (t, b, x, t + 1);
                }
                if let Some(&a) = seen1.get(&y) {
                    return (a, t, y, t + 1);
                }
            }
            t += 1;
        }
    }
}

// A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.
//
// Every language's standard zlib produces slightly different output, so challenge 51 uses this
// implementation instead: the compressed length is then the same everywhere.
// Its output is a valid raw DEFLATE stream that any inflater can read.

const LENGTH_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LENGTH_EXTRA: [usize; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [usize; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    acc: usize,
    n: usize,
}

impl BitWriter {
    /// Appends `count` bits, least significant first (how DEFLATE packs extra bits).
    fn bits(&mut self, value: usize, count: usize) {
        self.acc |= value << self.n;
        self.n += count;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// Appends a Huffman code, most significant bit first.
    fn code(&mut self, value: usize, count: usize) {
        for i in (0..count).rev() {
            self.bits((value >> i) & 1, 1);
        }
    }

    /// A literal/length symbol in the fixed Huffman code.
    fn symbol(&mut self, sym: usize) {
        match sym {
            0..=143 => self.code(0x30 + sym, 8),
            144..=255 => self.code(0x190 + sym - 144, 9),
            256..=279 => self.code(sym - 256, 7),
            _ => self.code(0xC0 + sym - 280, 8),
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

/// Index of the last table entry that does not exceed the value.
fn find_base(base: &[usize], value: usize) -> usize {
    base.iter().rposition(|&b| b <= value).unwrap()
}

pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::default();
    w.bits(1, 1); // last block
    w.bits(1, 2); // fixed Huffman codes
    let mut seen: HashMap<&[u8], Vec<usize>> = HashMap::new(); // 3-byte sequence -> its positions, oldest first
    let (mut i, n) = (0, data.len());
    while i < n {
        let (mut best_len, mut best_dist) = (0, 0);
        if let Some(positions) = data.get(i..i + 3).and_then(|key| seen.get(key)) {
            for &j in positions.iter().rev() {
                // nearest candidates first
                let mut length = 3;
                while length < 258 && i + length < n && data[j + length] == data[i + length] {
                    length += 1;
                }
                if length > best_len {
                    (best_len, best_dist) = (length, i - j); // a tie keeps the nearer match
                }
            }
        }
        let step = if best_len > 0 {
            let li = find_base(&LENGTH_BASE, best_len);
            w.symbol(257 + li);
            w.bits(best_len - LENGTH_BASE[li], LENGTH_EXTRA[li]);
            let di = find_base(&DIST_BASE, best_dist);
            w.code(di, 5);
            w.bits(best_dist - DIST_BASE[di], DIST_EXTRA[di]);
            best_len
        } else {
            w.symbol(data[i] as usize);
            1
        };
        for k in i..i + step {
            // index every position we pass
            if let Some(key) = data.get(k..k + 3) {
                seen.entry(key).or_default().push(k);
            }
        }
        i += step;
    }
    w.symbol(256); // end of block
    w.finish()
}

// Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.
//
// Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.

pub const SUBGROUP_MESSAGE: &[u8] = b"crazy flamboyant for the rap enjoyment";

/// Primes below 2^16 that divide n exactly once (repeated factors are skipped).
pub fn small_factors(n: &BigUint) -> Vec<u32> {
    let (mut n, mut out) = (n.clone(), Vec::new());
    for d in 2u32..1 << 16 {
        let mut count = 0;
        while (&n % d).is_zero() {
            n /= d;
            count += 1;
        }
        if count == 1 {
            out.push(d);
        }
    }
    out
}

/// Combines x = r_i (mod m_i) for pairwise coprime moduli into (x mod product of m_i, the product).
pub fn crt(residues: &[BigUint], moduli: &[BigUint]) -> (BigUint, BigUint) {
    let (mut x, mut m) = (BigUint::zero(), BigUint::one());
    for (r, modulus) in residues.iter().zip(moduli) {
        // Shift x by a multiple of m to fix it mod `modulus`.
        x += &m * (sub_mod(r, &x, modulus) * invmod(&m, modulus) % modulus);
        m *= modulus;
    }
    (x % &m, m)
}

fn subgroup_mac(key: &BigUint, message: &[u8]) -> Vec<u8> {
    hmac_sha256(&to_bytes(key), message)
}

/// Completes a key agreement with whatever public key he is given — he never checks its order.
pub struct Bob {
    p: BigUint,
    pub secret: BigUint,
    pub public: BigUint,
    pub queries: u32,
}

impl Bob {
    pub fn new(rng: &mut Rng, p: &BigUint, g: &BigUint, q: &BigUint) -> Self {
        let secret = rand_below(rng, q);
        let public = g.modpow(&secret, p);
        Bob { p: p.clone(), secret, public, queries: 0 }
    }

    pub fn respond(&mut self, h: &BigUint) -> (&'static [u8], Vec<u8>) {
        self.queries += 1;
        (SUBGROUP_MESSAGE, subgroup_mac(&h.modpow(&self.secret, &self.p), SUBGROUP_MESSAGE))
    }
}

/// Learns Bob's secret modulo each small factor r, until the product of the factors exceeds `enough`.
///
/// Returns (secret mod product, product, trace). If the factors run out first, the product is smaller.
pub fn confine(
    rng: &mut Rng, bob: &mut Bob, p: &BigUint, factors: &[u32], enough: &BigUint,
) -> (BigUint, BigUint, Vec<Value>) {
    let (mut residues, mut moduli, mut steps) = (Vec::new(), Vec::new(), Vec::new());
    let (mut product, order) = (BigUint::one(), p - 1u32);
    for &r in factors {
        if product > *enough {
            break;
        }
        let mut h = BigUint::one();
        while h.is_one() {
            // an element of order r
            h = (rand_below(rng, &order) + 1u32).modpow(&(&order / r), p);
        }
        let (message, tag) = bob.respond(&h);
        let (mut k, mut residue) = (BigUint::one(), 0u32);
        while subgroup_mac(&k, message) != tag {
            // only r values are possible for h^x
            k = k * &h % p;
            residue += 1;
        }
        residues.push(BigUint::from(residue));
        moduli.push(BigUint::from(r));
        product *= r;
        steps.push(json!({"r": r, "residue": residue, "tries": residue + 1}));
    }
    let (x, m) = crt(&residues, &moduli);
    (x, m, steps)
}

/// Integer square root (floor) by Newton's method.
pub fn isqrt(n: &BigUint) -> BigUint {
    if n < &BigUint::from(2u32) {
        return n.clone();
    }
    let mut x = BigUint::one() << n.bits().div_ceil(2);
    loop {
        let y = (&x + n / &x) >> 1;
        if y >= x {
            return x;
        }
        x = y;
    }
}

/// n mod k for a small k, one 64-bit digit at a time: no big-number division, no allocation.
fn mod_small(n: &BigUint, k: u64) -> usize {
    let radix = (u64::MAX % k + 1) % k; // 2^64 mod k
    n.iter_u64_digits().rev().fold(0, |acc, digit| (acc * radix + digit % k) % k) as usize
}

pub struct Kangaroo {
    pub index: BigUint,
    pub k: u64,
    pub tame_steps: u64,
    pub wild_steps: u64,
}

/// Finds the index of y to the base g, known to lie in [a, b], in about sqrt(b - a) steps.
///
/// A tame kangaroo starts from g^b and sets a trap where it stops; a wild one starts from y.
/// Both jump by 2^(position mod k), so once their paths meet they stay together.
pub fn kangaroo(p: &BigUint, g: &BigUint, y: &BigUint, a: &BigUint, b: &BigUint) -> Kangaroo {
    let width = b - a;
    let mean = (isqrt(&width) >> 1u32).to_u64().expect("the interval is too wide to search");
    let width = width.to_u128().unwrap();
    let mut k = 1;
    while ((1 << k) - 1) / k < mean {
        k += 1; // mean jump of about half the square root
    }
    loop {
        let jumps: Vec<BigUint> = (0..k).map(|i| g.modpow(&(BigUint::one() << i), p)).collect();
        let n = 4 * ((1 << k) - 1) / k; // the tame kangaroo makes four times the mean jump size in steps
        let (mut xt, mut yt) = (0u128, g.modpow(b, p));
        for _ in 0..n {
            let j = mod_small(&yt, k);
            xt += 1 << j;
            yt = yt * &jumps[j] % p;
        }
        let (mut xw, mut yw, mut wild) = (0u128, y.clone(), 0);
        while xw < width + xt {
            let j = mod_small(&yw, k);
            xw += 1 << j;
            yw = yw * &jumps[j] % p;
            wild += 1;
            if yw == yt {
                return Kangaroo { index: b + xt - xw, k, tame_steps: n, wild_steps: wild };
            }
        }
        k += 1; // the wild one jumped past the trap: change the jumps
    }
}

// Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.
//
// A point is a pair (x, y); the point at infinity (the group identity) is None.

pub type Point = Option<(BigUint, BigUint)>;

pub const CURVE_B: u32 = 11279326;

/// The curve of challenge 59 without its b, which the arithmetic never needs.
pub struct Curve {
    pub p: BigUint,
    /// a = -95051, stored modulo p.
    pub a: BigUint,
    pub g: Point,
    /// The prime order of g; the whole curve has 8 * n points.
    pub n: BigUint,
}

impl Curve {
    pub fn new() -> Self {
        let p = BigUint::from(233970423115425145524320034830162017933u128);
        Curve {
            a: &p - 95051u32,
            g: Some((BigUint::from(182u32), BigUint::from(85518893674295321206118380980485522083u128))),
            n: BigUint::from(29246302889428143187362802287225875743u128),
            p,
        }
    }

    /// Point addition. Note that the curve's b never appears: the formulas work on any curve with this a.
    pub fn add(&self, p1: &Point, p2: &Point) -> Point {
        let (Some((x1, y1)), Some((x2, y2))) = (p1, p2) else {
            return p1.clone().or_else(|| p2.clone());
        };
        let p = &self.p;
        if x1 == x2 && ((y1 + y2) % p).is_zero() {
            return None;
        }
        // Differences go through sub_mod: unsigned numbers cannot dip below zero.
        let m = if p1 == p2 {
            (x1 * x1 * 3u32 + &self.a) * invmod(&(y1 * 2u32), p) % p
        } else {
            sub_mod(y2, y1, p) * invmod(&sub_mod(x2, x1, p), p) % p
        };
        let x3 = sub_mod(&(&m * &m), &(x1 + x2), p);
        let y3 = sub_mod(&(m * sub_mod(x1, &x3, p)), y1, p);
        Some((x3, y3))
    }

    /// Scalar multiplication by double-and-add.
    pub fn mul(&self, k: &BigUint, point: &Point) -> Point {
        let (mut result, mut point) = (None, point.clone());
        for i in 0..k.bits() {
            if k.bit(i) {
                result = self.add(&result, &point);
            }
            point = self.add(&point, &point);
        }
        result
    }

    /// x^3 + a*x + b mod p, the right-hand side of the curve equation.
    fn rhs(&self, x: &BigUint, b: u32) -> BigUint {
        (x * x * x + &self.a * x + b) % &self.p
    }

    pub fn on_curve(&self, point: &Point, b: u32) -> bool {
        point.as_ref().is_none_or(|(x, y)| y * y % &self.p == self.rhs(x, b))
    }

    /// A pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a non-zero square.
    pub fn random_point(&self, rng: &mut Rng, b: u32) -> Point {
        loop {
            let x = rand_below(rng, &self.p);
            if let Some(y) = sqrt_mod(&self.rhs(&x, b), &self.p).filter(|y| !y.is_zero()) {
                return Some((x, y));
            }
        }
    }
}

impl Default for Curve {
    fn default() -> Self {
        Self::new()
    }
}

/// A square root of n modulo the prime p by Tonelli–Shanks, or None if n is not a square.
pub fn sqrt_mod(n: &BigUint, p: &BigUint) -> Option<BigUint> {
    let (n, last) = (n % p, p - 1u32);
    if n.is_zero() {
        return Some(n);
    }
    let half = &last >> 1;
    if !n.modpow(&half, p).is_one() {
        return None;
    }
    let s = last.trailing_zeros().unwrap();
    let q = &last >> s;
    let mut z = BigUint::from(2u32);
    while z.modpow(&half, p) != last {
        z += 1u32; // the smallest non-residue
    }
    let (mut m, mut c, mut t) = (s, z.modpow(&q, p), n.modpow(&q, p));
    let mut r = n.modpow(&((q + 1u32) >> 1), p);
    while !t.is_one() {
        let (mut i, mut t2) = (0, t.clone());
        while !t2.is_one() {
            t2 = &t2 * &t2 % p;
            i += 1;
        }
        let b = c.modpow(&(BigUint::one() << (m - i - 1)), p);
        (m, c) = (i, &b * &b % p);
        (t, r) = (t * &c % p, r * b % p);
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both divisions must agree with Python's `a // b` and `-(-a // b)` for every sign combination.
    #[test]
    fn division_rounds_like_python() {
        let cases = [(7, 2, 3, 4), (-7, 2, -4, -3), (7, -2, -4, -3), (-7, -2, 3, 4), (-6, 2, -3, -3), (0, 5, 0, 0)];
        for (a, b, floor, ceil) in cases {
            let (a, b) = (BigInt::from(a), BigInt::from(b));
            assert_eq!(floor_div(&a, &b), BigInt::from(floor), "{a} // {b}");
            assert_eq!(ceil_div(&a, &b), BigInt::from(ceil), "ceil({a} / {b})");
        }
    }
}
