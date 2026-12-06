//! Shared primitives for the cryptopals solutions (Rust).
use std::fs;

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
