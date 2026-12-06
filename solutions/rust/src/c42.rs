//! Challenge 42 — Bleichenbacher's e=3 RSA Attack.
//!
//! A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
//! that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
//! take an ordinary cube root: no private key is involved.
use cryptopals::{from_bytes, hex_encode, hexnum, icbrt, rsa_keygen, sha1, to_block, Rng};
use num_bigint::BigUint;
use serde_json::{json, Value};

const MESSAGE: &[u8] = b"hi mom";
const ASN1_SHA1: [u8; 15] = [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];
const SIZE: usize = 128; // bytes in a 1024-bit modulus

/// 00 ASN.1 HASH: what follows the FF bytes of a signature block.
fn tail(message: &[u8]) -> Vec<u8> {
    [&[0][..], &ASN1_SHA1, &sha1(message)].concat()
}

/// The only block a correct verifier accepts: the hash sits at the very end.
fn proper_block(message: &[u8]) -> Vec<u8> {
    let tail = tail(message);
    [&[0, 1][..], &vec![0xFF; SIZE - 2 - tail.len()], &tail].concat()
}

fn cube_block(n: &BigUint, signature: &BigUint) -> Vec<u8> {
    to_block(&signature.modpow(&BigUint::from(3u32), n), SIZE)
}

fn sloppy_verify(n: &BigUint, message: &[u8], signature: &BigUint) -> bool {
    let block = cube_block(n, signature);
    let ff = block[2..].iter().take_while(|&&b| b == 0xFF).count();
    // The bug: nothing checks what follows the hash.
    block[..2] == [0, 1] && ff > 0 && block[2 + ff..].starts_with(&tail(message))
}

fn strict_verify(n: &BigUint, message: &[u8], signature: &BigUint) -> bool {
    cube_block(n, signature) == proper_block(message)
}

pub fn solve() -> (String, Value) {
    let key = rsa_keygen(&mut Rng::new(42), 512);
    let n = &key.n;

    let prefix = [&[0, 1, 0xFF][..], &tail(MESSAGE)].concat();
    let target = from_bytes(&[&prefix[..], &vec![0; SIZE - prefix.len()]].concat());
    let forged = icbrt(&target) + 1u32; // the next integer up: its cube keeps the prefix intact
    let cube = forged.pow(3);

    let real = from_bytes(&proper_block(MESSAGE)).modpow(&key.d, n);
    let accepted = sloppy_verify(n, MESSAGE, &forged);
    let data = json!({
        "message": String::from_utf8_lossy(MESSAGE),
        "digest": hex_encode(&sha1(MESSAGE)),
        "prefix": hex_encode(&prefix),
        "forged": hexnum(&forged),
        "cubed": hex_encode(&to_block(&cube, SIZE)),
        "garbage_len": SIZE - prefix.len(),
        "wraps_modulus": cube >= *n,
        "sloppy_accepts_forged": accepted,
        "strict_accepts_forged": strict_verify(n, MESSAGE, &forged),
        "strict_accepts_real": strict_verify(n, MESSAGE, &real),
    });
    (accepted.to_string(), data)
}
