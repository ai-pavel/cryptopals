/**
 * Challenge 37 — Break SRP with a zero key.
 *
 * The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
 * S is 0 no matter what the password is, so the client can compute the proof without knowing it.
 */
import {
  dec, fromUtf8, hexnum, hmacSha256, NIST_P as N, Rng, sha256, SrpServer, toHex, type Solution,
} from "./lib.ts";

const PASSWORD = fromUtf8("correct horse battery staple");

export function solve(): Solution {
  const rng = new Rng(37);
  const server = new SrpServer(rng, PASSWORD);
  const cases: { A: string; server_s: string; proof: string; ok: boolean }[] = [];
  for (const [name, bigA] of [["0", 0n], ["N", N], ["2N", 2n * N]] as const) {
    const [salt] = server.hello(bigA);
    const proof = hmacSha256(sha256(dec(0n)), salt); // we know S will be 0
    const ok = server.check(proof);
    cases.push({ A: name, server_s: hexnum(server.s), proof: toHex(proof), ok });
  }
  return [`${cases.filter((c) => c.ok).length}/${cases.length}`, { cases }];
}
