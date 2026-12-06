/**
 * Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).
 *
 * A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
 * anyone can construct a different public key under which someone else's signature verifies:
 * in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
 */
import {
  bitLength, concat, crt, EC_G as G, EC_N as N, ecAdd, ecMul, fromBytes, fromHex, fromUtf8, hexnum, invmod,
  isProbablePrime, modpow, randBelow, Rng, rsaKeygen, samePoint, sha1, sha256, toUtf8, type Point, type Solution,
} from "./lib.ts";

const MESSAGE = fromUtf8("I, Alice, wrote this");
const ASN1_SHA1 = fromHex("3021300906052b0e03021a05000414");
const SMALL_PRIMES: number[] = [];
for (let n = 3; n < 2000; n += 2) {
  if (!SMALL_PRIMES.some((d) => d < 45 && n % d === 0)) SMALL_PRIMES.push(n);
}
const PRIME_BITS = 260;

type Signature = [r: bigint, s: bigint];
type SmoothPrime = [p: bigint, factors: number[], tries: number];

const digest = (message: Uint8Array): bigint => fromBytes(sha256(message)) % N;
const hexPoint = (point: Point): string[] => point!.map(hexnum);

function ecdsaSign(message: Uint8Array, d: bigint, k: bigint): Signature {
  const r = ecMul(k, G)![0] % N;
  return [r, ((digest(message) + d * r) * invmod(k, N)) % N];
}

function ecdsaVerify(message: Uint8Array, [r, s]: Signature, pub: Point, base: Point = G): boolean {
  const w = invmod(s, N);
  const point = ecAdd(ecMul((digest(message) * w) % N, base), ecMul((r * w) % N, pub));
  return point !== null && point[0] % N === r;
}

/** PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest. */
function pad(message: Uint8Array, size: number): bigint {
  const tail = concat(Uint8Array.of(0), ASN1_SHA1, sha1(message));
  return fromBytes(concat(Uint8Array.of(0, 1), new Uint8Array(size - 2 - tail.length).fill(0xff), tail));
}

/**
 * A prime p = 2 * (product of distinct small primes) + 1 for which every number in `roots` is a
 * primitive root. Returns [p, the small primes, candidates tried].
 */
function smoothPrime(rng: Rng, banned: number[], roots: bigint[]): SmoothPrime {
  for (let tries = 1; ; tries++) {
    const chosen: number[] = [];
    let product = 2n;
    while (bitLength(product) < PRIME_BITS) {
      const f = SMALL_PRIMES[rng.randint(0, SMALL_PRIMES.length - 1)];
      if (!chosen.includes(f) && !banned.includes(f)) {
        chosen.push(f);
        product *= BigInt(f);
      }
    }
    const p = product + 1n;
    if (!isProbablePrime(p)) continue;
    if (roots.every((g) => [2, ...chosen].every((f) => modpow(g, (p - 1n) / BigInt(f), p) !== 1n))) {
      return [p, chosen.sort((a, b) => a - b), tries];
    }
  }
}

/** Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time. */
function dlogSmooth(g: bigint, y: bigint, p: bigint, factors: number[]): bigint {
  const moduli = factors.map(BigInt);
  const residues = moduli.map((f) => {
    const [gf, yf] = [modpow(g, (p - 1n) / f, p), modpow(y, (p - 1n) / f, p)]; // both now live in the subgroup of order f
    let e = 0n;
    for (let cur = 1n; cur !== yf; cur = (cur * gf) % p) e++;
    return e;
  });
  return crt(residues, moduli)[0];
}

export function solve(): Solution {
  const rng = new Rng(61);

  // --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
  const d = 1n + randBelow(rng, N - 1n);
  const qAlice = ecMul(d, G);
  const sig = ecdsaSign(MESSAGE, d, 1n + randBelow(rng, N - 1n));
  const [r, s] = sig;
  const dEve = 1n + randBelow(rng, N - 1n);
  const [u1, u2] = [(digest(MESSAGE) * invmod(s, N)) % N, (r * invmod(s, N)) % N];
  const bigR = ecAdd(ecMul(u1, G), ecMul(u2, qAlice)); // the point the verifier reconstructs
  const gEve = ecMul(invmod((u1 + u2 * dEve) % N, N), bigR);
  const qEve = ecMul(dEve, gEve);
  const ecdsa = {
    r: hexnum(r), s: hexnum(s),
    alice_key: hexPoint(qAlice),
    eve_base: hexPoint(gEve),
    eve_key: hexPoint(qEve),
    alice_verifies: ecdsaVerify(MESSAGE, sig, qAlice),
    eve_verifies: ecdsaVerify(MESSAGE, sig, qEve, gEve),
    eve_base_has_order_n: ecMul(N, gEve) === null,
    keys_differ: !samePoint(qEve, qAlice),
  };

  // --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
  const key = rsaKeygen(rng);
  const padded = pad(MESSAGE, (bitLength(key.n) + 7) >> 3);
  const signature = modpow(padded, key.d, key.n);
  const [p, pFactors, pTries] = smoothPrime(rng, [], [signature, padded]);
  const [q, qFactors, qTries] = smoothPrime(rng, pFactors, [signature, padded]);
  const ep = dlogSmooth(signature, padded, p, [2, ...pFactors]);
  const eq = dlogSmooth(signature, padded, q, [2, ...qFactors]);
  const halfQ = (q - 1n) / 2n; // p-1 and q-1 share only the factor 2
  const eEve = crt([ep, eq % halfQ], [p - 1n, halfQ])[0];
  const nEve = p * q;
  const rsa = {
    alice_n: hexnum(key.n),
    signature: hexnum(signature),
    alice_verifies: modpow(signature, key.e, key.n) === padded,
    p: hexnum(p), q: hexnum(q),
    p_factors: pFactors, q_factors: qFactors,
    candidates_tried: pTries + qTries,
    eve_e: hexnum(eEve), eve_n: hexnum(nEve),
    eve_n_larger: nEve > key.n,
    eve_verifies: modpow(signature, eEve, nEve) === padded,
    eve_has_private_key: modpow(modpow(padded, eEve, nEve), invmod(eEve, (p - 1n) * (q - 1n)), nEve) === padded,
  };

  const forged = Number(ecdsa.eve_verifies) + Number(rsa.eve_verifies);
  return [`${forged}/2`, { message: toUtf8(MESSAGE), ecdsa, rsa }];
}
