//! Challenge 17 — The CBC padding oracle.
//!
//! The server only says whether the padding of a decrypted message is valid. That single bit is
//! enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
use cryptopals::{
    cbc_decrypt, cbc_encrypt, hex_blocks, hex_encode, pkcs7_pad, pkcs7_unpad, read_base64_lines,
    xor, Rng,
};
use serde_json::{json, Value};

/// The server side: it alone knows the key.
struct Server {
    rng: Rng,
    key: Vec<u8>,
}

impl Server {
    fn new() -> Self {
        let mut rng = Rng::new(17);
        let key = rng.bytes(16);
        Server { rng, key }
    }

    /// Encrypts one of the lines at random: (IV, ciphertext, line number).
    fn encrypt_one(&mut self) -> (Vec<u8>, Vec<u8>, u32) {
        let lines = read_base64_lines("data/17.txt");
        let pick = self.rng.randint(0, lines.len() as u32 - 1);
        let iv = self.rng.bytes(16);
        let ct = cbc_encrypt(&self.key, &iv, &pkcs7_pad(&lines[pick as usize], 16));
        (iv, ct, pick)
    }

    /// The oracle: everything the attacker ever learns.
    fn padding_ok(&self, iv: &[u8], ct: &[u8]) -> bool {
        pkcs7_unpad(&cbc_decrypt(&self.key, iv, ct)).is_ok()
    }
}

pub fn solve() -> (String, Value) {
    let mut server = Server::new();
    let (iv, ct, pick) = server.encrypt_one();
    let chain: Vec<&[u8]> = std::iter::once(&iv[..]).chain(ct.chunks(16)).collect();
    let (mut steps, mut padded, mut queries) = (Vec::new(), Vec::new(), 0);

    for (b, pair) in chain.windows(2).enumerate() {
        let (prev, target) = (pair[0], pair[1]);
        let mut inter = [0u8; 16]; // AES^-1(target): what the cipher outputs before the CBC XOR
        for pos in (0..16).rev() {
            let pad = 16 - pos as u8;
            // Bytes after pos are forced to decrypt to `pad`; byte pos is the one we search.
            let mut forged = [0u8; 16];
            for j in pos + 1..16 {
                forged[j] = inter[j] ^ pad;
            }
            let mut tries = 0;
            let guess = (0..=255u8)
                .find(|&guess| {
                    forged[pos] = guess;
                    tries += 1;
                    if !server.padding_ok(&forged, target) {
                        return false;
                    }
                    if pos < 15 {
                        return true;
                    }
                    // "...02 02" would also pass. Changing byte 14 breaks that but keeps "...01".
                    forged[14] ^= 0xFF;
                    tries += 1;
                    let still_ok = server.padding_ok(&forged, target);
                    forged[14] ^= 0xFF;
                    still_ok
                })
                .expect("no guess gives valid padding");
            queries += tries;
            inter[pos] = guess ^ pad;
            steps.push(json!({
                "block": b, "pos": pos, "pad": pad, "guess": guess, "tries": tries,
                "inter": inter[pos], "prev": prev[pos], "byte": inter[pos] ^ prev[pos],
            }));
        }
        padded.extend(xor(&inter, prev));
    }

    let unpadded = pkcs7_unpad(&padded).expect("bad padding").to_vec();
    let text = String::from_utf8(unpadded).expect("plaintext is not UTF-8");
    let data = json!({
        "picked": pick,
        "iv": hex_encode(&iv),
        "blocks": hex_blocks(&ct),
        "steps": steps,
        "queries": queries,
        "padded": hex_encode(&padded),
        "plaintext": text,
    });
    (text, data)
}
