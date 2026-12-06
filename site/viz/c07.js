// Challenge 7: ECB — every 16-byte block is decrypted independently with the same key.
import { tr, h, hexBytes, chr, kv } from "./common.js";

export function render(el, d) {
  const table = h("table", { class: "blocks" });
  d.blocks.forEach((b, i) => table.append(h("tr", {},
    h("td", { class: "i" }, String(i)),
    h("td", {}, b.ciphertext.match(/.{8}/g).join(" ")),
    h("td", { class: "arrow" }, "AES⁻¹ →"),
    h("td", {}, hexBytes(b.plaintext).map(chr).join("")))));
  el.append(
    h("p", {}, tr("В режиме ECB шифртекст режется на блоки по 16 байт, и каждый блок проходит через AES отдельно — без связи с соседями. Последний блок содержит дополнение PKCS#7.",
      "In ECB mode the ciphertext is cut into 16-byte blocks and each block goes through AES on its own, with no link to its neighbours. The last block carries PKCS#7 padding.")),
    kv({ [tr("ключ", "key")]: d.key, [tr("блоков", "blocks")]: d.blocks.length, [tr("байт", "bytes")]: d.blocks.length * 16 }),
    h("h3", {}, tr("Блоки", "Blocks")), h("div", { class: "scroll", style: "max-height:300px" }, table),
    h("h3", {}, tr("Открытый текст", "Plaintext")), h("pre", { class: "text" }, d.plaintext),
  );
}
