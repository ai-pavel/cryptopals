/**
 * Runs one challenge: node solutions/ts/main.ts <number>.
 *
 * Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
 */
import type { Solution } from "./lib.ts";

const n = Number(process.argv[2]);
const mod: { solve: () => Solution } = await import(`./c${String(n).padStart(2, "0")}.ts`);
const start = process.hrtime.bigint();
const [answer, data] = mod.solve();
const elapsed_us = Number((process.hrtime.bigint() - start) / 1000n);
process.stdout.write(JSON.stringify({ challenge: n, language: "ts", answer, elapsed_us, data }));
