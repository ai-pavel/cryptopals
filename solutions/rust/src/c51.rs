//! Challenge 51 — Compression Ratio Side-Channel Attacks.
//!
//! The request is compressed before it is encrypted, and encryption does not hide length. If our
//! injected text repeats part of the secret cookie, the request compresses better and gets shorter.
//! Guessing the cookie one character at a time and watching the length reveals it.
use cryptopals::{cbc_encrypt, ctr, deflate, pkcs7_pad, Rng};
use serde_json::{json, Value};

const SESSION_ID: &str = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=";
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
/// A character that cannot be the next cookie character: the size of a wrong guess.
const PROBE: u8 = b'~';
const MAX_LEN: usize = 64;

/// Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
/// bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
fn shifters() -> Vec<u8> {
    (0..128u32).map(|i| 144 + if i < 112 { i * 37 % 112 } else { ((i - 112) * 41 + 3) % 112 } as u8).collect()
}

/// The payload is raw bytes (the shifters are not valid UTF-8), one byte per character.
fn request(payload: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid={SESSION_ID}\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    [head.as_bytes(), payload].concat()
}

/// Recovers the cookie one character at a time; returns it with one trace entry per character.
fn recover(mut oracle: impl FnMut(&[u8]) -> usize) -> (String, Vec<Value>) {
    let shifters = shifters();
    let (mut known, mut steps) = (String::new(), Vec::new());
    while known.len() < MAX_LEN {
        let base = format!("sessionid={known}");
        let payload = |shift: usize, guess: u8| [&shifters[..shift], base.as_bytes(), &[guess]].concat();
        let (mut found, mut previous) = (None, 0);
        for shift in 0..shifters.len() {
            let wrong = oracle(&payload(shift, PROBE));
            let crossed = wrong > previous;
            previous = wrong;
            if !crossed {
                continue; // a wrong guess still fits in the same number of blocks: no signal here
            }
            // A wrong guess has just spilled into a new byte or block; the right one may still fit.
            let sizes: Vec<usize> = ALPHABET.iter().map(|&c| oracle(&payload(shift, c))).collect();
            let low = *sizes.iter().min().unwrap();
            if low < wrong && sizes.iter().filter(|&&size| size == low).count() == 1 {
                let winner = ALPHABET[sizes.iter().position(|&size| size == low).unwrap()] as char;
                found = Some(json!({
                    "pos": known.len(), "char": winner, "shift": shift, "size": low, "wrong_size": wrong,
                }));
                known.push(winner);
                break;
            }
        }
        let Some(step) = found else { break }; // nothing stands out: the cookie has ended
        steps.push(step);
        if known.ends_with('=') && known.len() % 4 == 0 {
            break; // base64 padding marks the end
        }
    }
    (known, steps)
}

pub fn solve() -> (String, Value) {
    let mut rng = Rng::new(51);
    let mut run = |cbc: bool| {
        let mut queries = 0u64;
        let (found, steps) = recover(|payload| {
            queries += 1;
            let packed = deflate(&request(payload));
            let key = rng.bytes(16); // a fresh key and IV for every request
            match cbc {
                false => ctr(&key, 0, &packed).len(),
                true => cbc_encrypt(&key, &rng.bytes(16), &pkcs7_pad(&packed, 16)).len(),
            }
        });
        json!({"recovered": found, "correct": found == SESSION_ID, "queries": queries, "steps": steps})
    };
    let (stream, cbc) = (run(false), run(true));

    let answer = stream["recovered"].as_str().unwrap().to_string();
    let data = json!({
        "request_len": request(b"").len(),
        "compressed_len": deflate(&request(b"")).len(),
        "alphabet": ALPHABET.len(),
        "stream": stream,
        "cbc": cbc,
    });
    (answer, data)
}
