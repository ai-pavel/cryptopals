/**
 * Challenge 36 — Implement Secure Remote Password (SRP).
 *
 * The server proves nothing about the password it does not already store, and an eavesdropper sees
 * only values that do not allow an offline guess. Both sides must arrive at the same secret S.
 */
import {
  fromUtf8, hexnum, modpow, NIST_G as G, NIST_P as N, randBelow, Rng, srpClientProof, SrpServer, toHex,
  type Solution,
} from "./lib.ts";

const EMAIL = "alice@example.com";
const PASSWORD = fromUtf8("correct horse battery staple");

function login(rng: Rng, server: SrpServer, password: Uint8Array) {
  const a = randBelow(rng, N);
  const bigA = modpow(G, a, N);
  const [salt, bigB] = server.hello(bigA);
  const [proof, s] = srpClientProof(salt, password, a, bigA, bigB);
  const ok = server.check(proof);
  return {
    A: hexnum(bigA), B: hexnum(bigB), salt: toHex(salt), proof: toHex(proof),
    client_s: hexnum(s), server_s: hexnum(server.s), ok,
  };
}

export function solve(): Solution {
  const rng = new Rng(36);
  const server = new SrpServer(rng, PASSWORD);
  const good = login(rng, server, PASSWORD);
  const bad = login(rng, server, fromUtf8("wrong password"));
  return [good.ok && !bad.ok ? "OK" : "FAIL", {
    email: EMAIL,
    verifier: hexnum(server.v),
    good,
    bad,
  }];
}
