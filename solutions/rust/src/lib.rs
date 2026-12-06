//! Shared primitives for the cryptopals solutions (Rust).
use std::collections::HashSet;
use std::fs;

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;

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
