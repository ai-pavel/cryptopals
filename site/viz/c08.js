// Challenge 8: ECB is deterministic — equal plaintext blocks give equal ciphertext blocks.
import { tr, h, kv, barChart } from "./common.js";

export function render(el, d) {
  const w = d.winner, wi = w.line - 1;
  const seen = new Map();
  for (const b of w.blocks) seen.set(b, (seen.get(b) ?? 0) + 1);
  const groups = [...seen].filter(([, c]) => c > 1).map(([b]) => b);
  el.append(
    h("p", {}, tr("У случайных данных и у стойких режимов 16-байтовые блоки практически никогда не повторяются. В ECB повтор блока открытого текста сразу виден в шифртексте.",
      "With random data and with sound modes, 16-byte blocks practically never repeat. In ECB a repeated plaintext block shows up directly in the ciphertext.")),
    barChart({
      title: tr("Число повторяющихся блоков в каждой строке 8.txt", "Number of repeated blocks in each line of 8.txt"),
      items: d.per_line.map((r) => ({ value: r.repeats, tip: `${tr("строка", "line")} ${r.line}\n${tr("повторов", "repeats")}: ${r.repeats}` })),
      mark: wi, markNote: tr(`строка ${w.line}, повторов: ${d.per_line[wi].repeats} — это ECB`, `line ${w.line}, repeats: ${d.per_line[wi].repeats} — this is ECB`), height: 120,
      xLabels: ["1", String(Math.round(d.per_line.length / 2)), String(d.per_line.length)],
    }),
    h("h3", {}, tr(`Блоки строки ${w.line}`, `Blocks of line ${w.line}`)),
    kv({ [tr("блоков", "blocks")]: w.blocks.length, [tr("уникальных", "unique")]: seen.size }),
    h("div", { class: "chips" }, w.blocks.map((b, i) => {
      const g = groups.indexOf(b);
      return h("span", { class: "chip", style: g >= 0 ? `border-left-color:var(--series-${g + 1})` : "",
        title: g >= 0 ? tr(`встречается раз: ${seen.get(b)}`, `occurs ${seen.get(b)} times`) : tr("уникальный блок", "unique block") },
        `${String(i).padStart(2, " ")}  ${b.match(/.{8}/g).join(" ")}${g >= 0 ? `  ×${seen.get(b)}` : ""}`);
    })),
  );
}
