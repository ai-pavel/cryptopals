// Challenge 1: three bytes (24 bits) are cut into four 6-bit numbers — indices into the base64 alphabet.
import { tr, h, hexBytes, hex2, bits, chr, kv } from "./common.js";

export function render(el, d) {
  const bytes = hexBytes(d.input_hex);
  el.append(
    h("p", {}, tr("Каждые 3 байта входа — это 24 bits. Они делятся на 4 группы по 6 бит, и каждая группа выбирает один символ из 64-символьного алфавита.",
      "Every 3 input bytes are 24 bits. They split into 4 groups of 6 bits, and each group picks one character from the 64-character alphabet.")),
    kv({ "hex": d.input_hex, "base64": d.base64, [tr("текст", "text")]: bytes.map(chr).join("") }),
    h("div", { class: "legend" }, [1, 2, 3, 4].map((i) =>
      h("span", {}, h("i", { style: `background:var(--series-${i})` }), tr(`символ ${i} тройки`, `character ${i} of the triple`)))),
  );
  const cards = h("div", { class: "cards" });
  for (let i = 0; i < bytes.length; i += 3) {
    const tri = bytes.slice(i, i + 3);
    const all = tri.map((b) => bits(b)).join("").padEnd(24, "0");
    const sext = [0, 6, 12, 18].map((o) => all.slice(o, o + 6));
    cards.append(h("div", { class: "card" },
      h("div", {}, tri.map((b) => `${hex2(b)} `).join(""), h("span", { style: "color:var(--text-muted)" }, `«${tri.map(chr).join("")}»`)),
      h("div", { class: "bits", style: "margin:6px 0" }, sext.map((s, k) =>
        h("span", { style: `border-color:var(--series-${k + 1})` }, s))),
      h("div", { style: "color:var(--text-muted)" }, sext.map((s) => String(parseInt(s, 2)).padStart(2, " ")).join(" · ")),
      h("div", { class: "big" }, d.base64.slice((i / 3) * 4, (i / 3) * 4 + 4)),
    ));
  }
  el.append(cards);
}
