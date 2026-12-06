/**
 * Challenge 19 — Break fixed-nonce CTR mode using substitutions.
 *
 * Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
 * keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
 * Columns that only a few long lines reach have too little data — that is where guessing by hand
 * would have to take over.
 */
import {
  bestColumnKey, ctr, equal, readBase64Lines, Rng, toHex, toLatin1, type Solution,
} from "./lib.ts";

type Column = { col: number; samples: number; key: number; correct: boolean };

/** Returns the guessed keystream and one trace entry per column. */
function attack(ciphertexts: Uint8Array[], trueKeystream: Uint8Array): [Uint8Array, Column[]] {
  const width = Math.max(...ciphertexts.map((c) => c.length));
  const keystream = new Uint8Array(width);
  const columns: Column[] = [];
  for (let col = 0; col < width; col++) {
    const column = Uint8Array.from(ciphertexts.filter((c) => c.length > col), (c) => c[col]);
    const key = bestColumnKey(column, col === 0);
    keystream[col] = key;
    columns.push({ col, samples: column.length, key, correct: key === trueKeystream[col] });
  }
  return [keystream, columns];
}

export function solve(): Solution {
  const key = new Rng(19).bytes(16);
  const plaintexts = readBase64Lines("data/19.txt");
  const ciphertexts = plaintexts.map((p) => ctr(key, 0, p));
  const longest = Math.max(...plaintexts.map((p) => p.length));
  const trueKeystream = ctr(key, 0, new Uint8Array(longest)); // known only for scoring the result

  const [keystream, columns] = attack(ciphertexts, trueKeystream);
  const recovered = ciphertexts.map((c) => c.map((b, i) => b ^ keystream[i]));
  return [toLatin1(recovered[0]), {
    ciphertexts: ciphertexts.map(toHex),
    columns,
    recovered: recovered.map(toHex),
    correct_columns: columns.filter((c) => c.correct).length,
    exact_lines: recovered.filter((r, i) => equal(r, plaintexts[i])).length,
  }];
}
