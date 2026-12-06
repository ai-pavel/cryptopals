/**
 * Challenge 17 — The CBC padding oracle.
 *
 * The server only says whether the padding of a decrypted message is valid. That single bit is
 * enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
 */
import {
  blocks, cbcDecrypt, cbcEncrypt, concat, hexBlocks, pkcs7Pad, pkcs7Unpad, readBase64Lines, Rng,
  toHex, toUtf8, type Solution,
} from "./lib.ts";

const rng = new Rng(17);
const KEY = rng.bytes(16);

function encryptOne(): [iv: Uint8Array, ct: Uint8Array, pick: number] {
  const lines = readBase64Lines("data/17.txt");
  const pick = rng.randint(0, lines.length - 1);
  const iv = rng.bytes(16);
  return [iv, cbcEncrypt(KEY, iv, pkcs7Pad(lines[pick])), pick];
}

/** The oracle: everything the attacker ever learns. */
function paddingOk(iv: Uint8Array, ct: Uint8Array): boolean {
  try {
    pkcs7Unpad(cbcDecrypt(KEY, iv, ct));
    return true;
  } catch {
    return false;
  }
}

export function solve(): Solution {
  const [iv, ct, pick] = encryptOne();
  const chain = [iv, ...blocks(ct)];
  const steps: Record<string, number>[] = [];
  const plain: Uint8Array[] = [];
  let queries = 0;

  for (let b = 1; b < chain.length; b++) {
    const prev = chain[b - 1];
    const target = chain[b];
    const inter = new Uint8Array(16); // AES^-1(target): what the cipher outputs before the CBC XOR
    for (let pos = 15; pos >= 0; pos--) {
      const pad = 16 - pos;
      // Bytes after pos are forced to decrypt to `pad`; byte pos is the one we search.
      const forged = new Uint8Array(16);
      for (let j = pos + 1; j < 16; j++) forged[j] = inter[j] ^ pad;
      let tries = 0;
      let guess = 0;
      for (let g = 0; g < 256; g++) {
        forged[pos] = guess = g;
        tries++;
        if (!paddingOk(forged, target)) continue;
        if (pos === 15) {
          // "...02 02" would also pass. Changing byte 14 breaks that but keeps "...01".
          forged[14] ^= 0xff;
          tries++;
          const stillOk = paddingOk(forged, target);
          forged[14] ^= 0xff;
          if (!stillOk) continue;
        }
        break;
      }
      queries += tries;
      inter[pos] = guess ^ pad;
      steps.push({
        block: b - 1, pos, pad, guess, tries,
        inter: inter[pos], prev: prev[pos], byte: inter[pos] ^ prev[pos],
      });
    }
    plain.push(inter.map((x, i) => x ^ prev[i]));
  }

  const padded = concat(...plain);
  const text = toUtf8(pkcs7Unpad(padded));
  return [text, {
    picked: pick,
    iv: toHex(iv),
    blocks: hexBlocks(ct),
    steps,
    queries,
    padded: toHex(padded),
    plaintext: text,
  }];
}
