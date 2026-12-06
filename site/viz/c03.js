// Challenge 3: try all 256 single-byte keys and pick by a frequency score.
import { tr, h, hexBytes, text, keyLabel, kv, barChart } from "./common.js";

export function render(el, d) {
  const out = h("div");
  const slider = h("input", { type: "range", min: 0, max: 255, value: d.best_key, "aria-label": tr("Ключ", "Key") });
  const show = (k) => {
    const c = d.candidates[k];
    slider.value = k;
    out.replaceChildren(
      kv({ [tr("ключ", "key")]: keyLabel(k), [tr("оценка", "score")]: c.score,
        [tr("статус", "status")]: k === d.best_key ? tr("лучший кандидат", "best candidate") : tr("отброшен", "rejected") }),
      h("pre", { class: "text" }, text(hexBytes(c.text_hex))));
  };
  slider.oninput = () => show(Number(slider.value));
  el.append(
    h("p", {}, tr("Шифртекст расшифровывается каждым из 256 ключей. Оценка — сумма частот английских букв; непечатаемый байт даёт штраф −200, поэтому почти все ключи уходят глубоко в минус.",
      "The ciphertext is decrypted with each of the 256 keys. The score is the sum of English letter frequencies; a non-printable byte costs −200, so almost every key ends up deep below zero.")),
    barChart({
      title: tr("Оценка расшифровки для каждого ключа", "Decryption score for each key"),
      items: d.candidates.map((c) => ({ value: c.score, tip: `${tr("ключ", "key")} ${keyLabel(c.key)}\n${tr("оценка", "score")} ${c.score}` })),
      mark: d.best_key, markNote: `${tr("лучший ключ", "best key")}: ${keyLabel(d.best_key)}`,
      selected: d.best_key, onSelect: show, xLabels: ["0x00", "0x40", "0x80", "0xc0", "0xff"],
    }),
    h("h3", {}, tr("Расшифровка выбранным ключом", "Decryption with the selected key")), slider, out);
  show(d.best_key);
}
