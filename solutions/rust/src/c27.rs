//! Challenge 27 — Recover the key from CBC with IV=Key.
//!
//! If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
//! P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
use cryptopals::{
    blocks, cbc_decrypt, cbc_encrypt, hex_blocks, hex_encode, latin1, pkcs7_pad, xor, Rng,
};
use serde_json::{json, Value};

const MESSAGE: &[u8] =
    b"comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon";

/// The receiver. Its error carries the decrypted bytes, as real systems often do.
fn receive(key: &[u8], ct: &[u8]) -> Result<(), Vec<u8>> {
    let plain = cbc_decrypt(key, key, ct); // the bug: the key doubles as the IV
    if plain.iter().any(|&b| b > 127) {
        return Err(plain);
    }
    Ok(())
}

pub fn solve() -> (String, Value) {
    let secret_key = Rng::new(27).bytes(16);
    let ct = cbc_encrypt(&secret_key, &secret_key, &pkcs7_pad(MESSAGE, 16));
    let c = blocks(&ct);
    let forged = [c[0], &[0; 16], c[0], &c[3..].concat()].concat();

    let leaked = receive(&secret_key, &forged).err().unwrap_or_default();
    let p = blocks(&leaked);
    let key = xor(p[0], p[2]);

    let data = json!({
        "cipher": hex_blocks(&ct),
        "forged": hex_blocks(&forged),
        "error_plain": hex_blocks(&leaked),
        "key": hex_encode(&key),
        "correct": key == secret_key,
        "decrypted_with_key": latin1(&cbc_decrypt(&key, &key, &ct)[..MESSAGE.len()]),
    });
    (hex_encode(&key), data)
}
