/**
 * Challenge 51 — Compression Ratio Side-Channel Attacks.
 *
 * The request is compressed before it is encrypted, and encryption does not hide length. If our
 * injected text repeats part of the secret cookie, the request compresses better and gets shorter.
 * Guessing the cookie one character at a time and watching the length reveals it.
 */
import { cbcEncrypt, ctr, deflate, pkcs7Pad, Rng, type Solution } from "./lib.ts";

const SESSION_ID = "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=";
const ALPHABET = [..."ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="];
// Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
// bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
const SHIFTERS = Array.from({ length: 128 }, (_, i) =>
  String.fromCharCode(144 + (i < 112 ? (i * 37) % 112 : ((i - 112) * 41 + 3) % 112))).join("");
const PROBE = "~"; // a character that cannot be the next cookie character: the size of a wrong guess
const MAX_LEN = 64;

type Mode = "stream" | "cbc";
type Oracle = { size: (payload: string) => number; calls: number };
type Step = { pos: number; char: string; shift: number; size: number; wrong_size: number };

function request(payload: string): Uint8Array {
  return Buffer.from(
    `POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=${SESSION_ID}\r\n` +
    `Content-Length: ${payload.length}\r\n\r\n${payload}`, "latin1");
}

function makeOracle(rng: Rng, mode: Mode): Oracle {
  const oracle: Oracle = {
    calls: 0,
    size(payload) {
      oracle.calls++;
      const packed = deflate(request(payload));
      const key = rng.bytes(16); // a fresh key and IV for every request
      if (mode === "stream") return ctr(key, 0, packed).length;
      return cbcEncrypt(key, rng.bytes(16), pkcs7Pad(packed)).length;
    },
  };
  return oracle;
}

/** Recovers the cookie one character at a time; returns it with one trace entry per character. */
function recover(oracle: Oracle): [string, Step[]] {
  let known = "";
  const steps: Step[] = [];
  while (known.length < MAX_LEN) {
    const base = "sessionid=" + known;
    let step: Step | undefined;
    let previous = -1;
    for (let shift = 0; shift < SHIFTERS.length && !step; shift++) {
      const pad = SHIFTERS.slice(0, shift);
      const wrong = oracle.size(pad + base + PROBE);
      const crossed = wrong > previous;
      previous = wrong;
      if (!crossed) continue; // a wrong guess still fits in the same number of blocks: no signal here
      // A wrong guess has just spilled into a new byte or block; the right one may still fit.
      const sizes = ALPHABET.map((c) => oracle.size(pad + base + c));
      const low = Math.min(...sizes);
      if (low < wrong && sizes.indexOf(low) === sizes.lastIndexOf(low)) {
        step = { pos: known.length, char: ALPHABET[sizes.indexOf(low)], shift, size: low, wrong_size: wrong };
      }
    }
    if (!step) break; // nothing stands out: the cookie has ended
    known += step.char;
    steps.push(step);
    if (step.char === "=" && known.length % 4 === 0) break; // base64 padding marks the end
  }
  return [known, steps];
}

export function solve(): Solution {
  const rng = new Rng(51);
  const run = (mode: Mode) => {
    const oracle = makeOracle(rng, mode);
    const [found, steps] = recover(oracle);
    return { recovered: found, correct: found === SESSION_ID, queries: oracle.calls, steps };
  };
  const stream = run("stream");
  const cbc = run("cbc");

  return [stream.recovered, {
    request_len: request("").length,
    compressed_len: deflate(request("")).length,
    alphabet: ALPHABET.length,
    stream,
    cbc,
  }];
}
