/**
 * Challenge 41 — Implement unpadded message recovery oracle.
 *
 * Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
 * by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
 */
import {
  fromBytes, fromUtf8, hexnum, invmod, modpow, randBelow, Rng, rsaDecrypt, rsaKeygen, sha1, toBytes, toHex,
  toUtf8, type RsaKey, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8("{ time: 1356304276, social: '555-55-5555' }");

/** Decrypts anything once; remembers hashes of what it has already seen. */
class Server {
  private readonly key: RsaKey;
  private readonly seen = new Set<string>();

  constructor(key: RsaKey) {
    this.key = key;
  }

  decrypt(c: bigint): bigint {
    const tag = toHex(sha1(toBytes(c)));
    if (this.seen.has(tag)) throw new Error("replay");
    this.seen.add(tag);
    return rsaDecrypt(this.key, c);
  }
}

export function solve(): Solution {
  const rng = new Rng(41);
  const key = rsaKeygen(rng);
  const { n, e } = key;
  const server = new Server(key);
  const c = modpow(fromBytes(MESSAGE), e, n);
  server.decrypt(c); // the legitimate user already sent it

  let rejected = false;
  try {
    server.decrypt(c);
  } catch {
    rejected = true;
  }

  const s = 2n + randBelow(rng, n - 2n);
  const cBlinded = (modpow(s, e, n) * c) % n;
  const pBlinded = server.decrypt(cBlinded);
  const recovered = toUtf8(toBytes((pBlinded * invmod(s, n)) % n));

  return [recovered, {
    n: hexnum(n), e: Number(e), c: hexnum(c),
    replay_rejected: rejected,
    s: hexnum(s),
    c_blinded: hexnum(cBlinded),
    p_blinded: hexnum(pBlinded),
    recovered,
  }];
}
