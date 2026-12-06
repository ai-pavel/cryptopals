/**
 * Challenge 31 — Implement and break HMAC-SHA1 with an artificial timing leak.
 *
 * The server compares the signature byte by byte and pauses 50 ms after each byte. A request with
 * one more correct byte takes 50 ms longer, so the signature can be guessed one byte at a time.
 */
import { fromUtf8, timingAttack, TimingServer, toHex, type Solution } from "./lib.ts";

const FILE = "foo";
const DELAY_US = 50_000;

export function solve(): Solution {
  const server = new TimingServer(31, DELAY_US, fromUtf8(FILE));
  const [signature, steps] = timingAttack(server, 1);
  const [ok] = server.request(signature);
  return [toHex(signature), {
    file: FILE,
    delay_us: DELAY_US,
    rounds: 1,
    steps,
    requests: server.requests,
    signature: toHex(signature),
    accepted: ok,
    // What the same attack would cost against a real server that really sleeps.
    real_time_s: Math.floor(server.clockUs / 1_000_000),
  }];
}
