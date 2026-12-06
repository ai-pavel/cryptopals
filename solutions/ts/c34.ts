/**
 * Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.
 *
 * The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
 * so the "shared secret" is zero and the attacker can derive the same key.
 */
import { fromUtf8, NIST_G, NIST_P, openSealed, Party, Rng, seal, toHex, toUtf8, type Solution } from "./lib.ts";

const MESSAGE = fromUtf8("Ice ice baby, too cold");

export function solve(): Solution {
  const rng = new Rng(34);
  const [p, g] = [NIST_P, NIST_G];
  const alice = new Party(rng);
  const bob = new Party(rng);
  const log: { from: string; to: string; what: string; note: string }[] = [];

  // A -> M -> B: the attacker swaps A for p.
  const bigA = alice.keygen(p, g);
  log.push({ from: "A", to: "M", what: "p, g, A", note: "real_public" });
  log.push({ from: "M", to: "B", what: "p, g, p", note: "replaced" });
  const bigB = bob.keygen(p, g);
  bob.finish(p);
  // B -> M -> A: the attacker swaps B for p.
  log.push({ from: "B", to: "M", what: "B", note: "real_public" });
  log.push({ from: "M", to: "A", what: "p", note: "replaced" });
  alice.finish(p);

  // Both sides now hold s = 0; the attacker knows that without knowing a or b.
  const packetA = seal(rng, alice.s, MESSAGE);
  log.push({ from: "A", to: "B", what: "AES-CBC(msg) + iv", note: "relayed" });
  const seenA = toUtf8(openSealed(0n, packetA));
  const packetB = seal(rng, bob.s, openSealed(bob.s, packetA));
  log.push({ from: "B", to: "A", what: "AES-CBC(msg) + iv", note: "relayed" });
  const seenB = toUtf8(openSealed(0n, packetB));

  return [seenA, {
    log,
    public_differ: bigA !== bigB,
    s_alice: Number(alice.s),
    s_bob: Number(bob.s),
    packet_a: toHex(packetA),
    packet_b: toHex(packetB),
    attacker_reads_a: seenA,
    attacker_reads_b: seenB,
    echo_received: toUtf8(openSealed(alice.s, packetB)),
  }];
}
