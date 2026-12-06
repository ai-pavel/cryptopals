/**
 * Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.
 *
 * With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
 * not enough. Repeating each measurement and comparing the totals averages the noise away.
 */
import { fromUtf8, JITTER_US, timingAttack, TimingServer, toHex, type Solution } from "./lib.ts";

const FILE = "foo";
const DELAY_US = 500;
const ROUNDS = 80;

export function solve(): Solution {
  // First show that the challenge 31 method (a single measurement) now fails.
  const naiveServer = new TimingServer(32, DELAY_US, fromUtf8(FILE));
  const [naive] = timingAttack(naiveServer, 1);
  const [naiveOk] = naiveServer.request(naive);
  let naivePrefix = 0;
  while (naivePrefix < 20 && naive[naivePrefix] === naiveServer.expected[naivePrefix]) naivePrefix++;

  const server = new TimingServer(32, DELAY_US, fromUtf8(FILE));
  const [signature, steps] = timingAttack(server, ROUNDS);
  const [ok] = server.request(signature);
  return [toHex(signature), {
    file: FILE,
    delay_us: DELAY_US,
    jitter_us: JITTER_US,
    naive: { rounds: 1, accepted: naiveOk, correct_bytes: naivePrefix },
    rounds: ROUNDS,
    steps,
    requests: server.requests,
    real_time_s: Math.floor(server.clockUs / 1_000_000),
    signature: toHex(signature),
    accepted: ok,
  }];
}
