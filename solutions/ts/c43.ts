/**
 * Challenge 43 — DSA key recovery from nonce.
 *
 * The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
 * k until g^k mod p mod q equals r, then solve the signing equation for the private key.
 */
import {
  DSA_G as G, DSA_P as P, DSA_Q as Q, dsaDigest, dsaSign, dsaVerify, fingerprint, fromUtf8, hexnum,
  keyFromNonce, modpow, randBelow, Rng, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8(
  "For those that envy a MC it can be hazardous to your health\n" +
  "So be friendly, a matter of life and death, just like a etch-a-sketch\n");
const Y = BigInt("0x" +
  "84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc" +
  "d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb" +
  "095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17");
const R = 548099063082341131477253921760299949438196259240n;
const S = 857042759984254168557880549501802188789837994940n;
const EXPECTED_FINGERPRINT = "0954edd5e0afe5542a4adf012611a91912a3ec16";

export function solve(): Solution {
  // Our own DSA works: sign and verify with a fresh key.
  const rng = new Rng(43);
  const xOwn = 1n + randBelow(rng, Q - 1n);
  const kOwn = 1n + randBelow(rng, Q - 1n);
  const hOwn = dsaDigest(fromUtf8("hello, DSA"));
  const yOwn = modpow(G, xOwn, P);
  const [rOwn, sOwn] = dsaSign(xOwn, hOwn, kOwn);
  const own = {
    r: hexnum(rOwn), s: hexnum(sOwn),
    valid: dsaVerify(yOwn, hOwn, rOwn, sOwn),
    tampered_valid: dsaVerify(yOwn, hOwn + 1n, rOwn, sOwn),
    key_from_known_nonce: keyFromNonce(hOwn, rOwn, sOwn, kOwn) === xOwn,
  };

  // The attack: walk through g^k for k = 1, 2, ... (one multiplication per step).
  const h = dsaDigest(MESSAGE);
  let found = -1;
  for (let k = 1, gk = 1n; k < 1 << 16; k++) {
    gk = (gk * G) % P;
    if (gk % Q === R) {
      found = k;
      break;
    }
  }
  const x = keyFromNonce(h, R, S, BigInt(found));
  const [r, s] = dsaSign(x, h, BigInt(found));

  return [fingerprint(x), {
    digest: hexnum(h),
    own,
    k: found,
    x: hexnum(x),
    public_key_matches: modpow(G, x, P) === Y,
    resigned_matches: r === R && s === S,
    fingerprint: fingerprint(x),
    fingerprint_ok: fingerprint(x) === EXPECTED_FINGERPRINT,
  }];
}
