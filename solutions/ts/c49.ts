/**
 * Challenge 49 — CBC-MAC Message Forgery.
 *
 * CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
 * 1. letting the sender choose the IV — it gives full control over the first message block;
 * 2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
 */
import {
  cbcEncrypt, concat, equal, fromUtf8, hexBlocks, pkcs7Pad, Rng, toHex, toLatin1, toUtf8, xor,
  type Solution,
} from "./lib.ts";

const KEY = new Rng(49).bytes(16);

type Transfer = { from: string; to: string; amount: number };

function cbcMac(message: Uint8Array, iv: Uint8Array): Uint8Array {
  return cbcEncrypt(KEY, iv, pkcs7Pad(message)).subarray(-16);
}

/** Protocol 2 server: from=X&tx_list=to:amount;to:amount. Malformed entries are skipped. */
function parseTransfers(message: Uint8Array): Transfer[] {
  const text = toLatin1(message);
  const sender = text.split("&")[0].replace(/^from=/, "");
  const out: Transfer[] = [];
  for (const entry of text.slice(text.indexOf("tx_list=") + 8).split(";")) {
    const colon = entry.indexOf(":");
    const [to, amount] = colon < 0 ? [entry, ""] : [entry.slice(0, colon), entry.slice(colon + 1)];
    if (/^[\p{L}\p{N}]+$/u.test(to) && /^\d+$/.test(amount)) {
      out.push({ from: sender, to, amount: Number(amount) });
    }
  }
  return out;
}

export function solve(): Solution {
  const rng = new Rng(4949);

  // --- Protocol 1: message || IV || MAC, the client picks the IV.
  // The attacker can get this signed, because it only moves the attacker's own money.
  const mine = fromUtf8("from=mally&to=mally&amount=1000000");
  const iv = rng.bytes(16);
  const mac = cbcMac(mine, iv);
  // Change the first block and compensate in the IV: block0 XOR IV stays the same.
  const forged = fromUtf8("from=alice&to=mally&amount=1000000");
  const forgedIv = xor(iv, xor(mine.subarray(0, 16), forged.subarray(0, 16)));
  const part1 = {
    signed: toUtf8(mine), iv: toHex(iv), mac: toHex(mac),
    forged: toUtf8(forged), forged_iv: toHex(forgedIv),
    accepted: equal(cbcMac(forged, forgedIv), mac),
  };

  // --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
  const zero = new Uint8Array(16);
  const captured = fromUtf8("from=alice&tx_list=bob:10;carol:25");
  const capturedMac = cbcMac(captured, zero);
  // A second message the attacker can get signed for its own account.
  const extra = fromUtf8("from=mally&tx_list=mally:1;mally:1000000");
  const extraMac = cbcMac(extra, zero);
  // Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
  const forged2 = concat(pkcs7Pad(captured), xor(extra.subarray(0, 16), capturedMac), extra.subarray(16));
  const part2 = {
    captured: toUtf8(captured), captured_mac: toHex(capturedMac),
    extra: toUtf8(extra), extra_mac: toHex(extraMac),
    forged_blocks: hexBlocks(forged2),
    forged_mac: toHex(extraMac),
    accepted: equal(cbcMac(forged2, zero), extraMac),
    transfers: parseTransfers(forged2),
  };

  const stolen = (part1.accepted ? 1000000 : 0) + part2.transfers
    .filter((t) => t.from === "alice" && t.to === "mally")
    .reduce((sum, t) => sum + t.amount, 0);
  return [String(stolen), { controlled_iv: part1, length_extension: part2, stolen }];
}
