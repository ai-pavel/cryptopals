// Challenge 35: Diffie–Hellman with a malicious generator — g = 1, g = p and g = p − 1 side by side.
import { tr, h, verdict } from "./common.js";
import { bigRow } from "./bignum.js";
import { party, parties, stepTable } from "./parties.js";

export function render(el, d) {
  const info = {
    "1": {
      title: "g = 1",
      why: tr("Единица в любой степени — единица. Оба открытых значения равны 1, и общий секрет тоже.",
        "One raised to any power is one. Both public values are 1, and so is the shared secret."),
      deduce: tr("s = 1 всегда", "s = 1, always"),
    },
    "p": {
      title: "g = p",
      why: tr("Любая степень p делится на p, то есть равна 0 по модулю p. Оба открытых значения — нули, секрет тоже.",
        "Every power of p is divisible by p, that is, equals 0 modulo p. Both public values are zero, and so is the secret."),
      deduce: tr("s = 0 всегда", "s = 0, always"),
    },
    "p-1": {
      title: "g = p − 1",
      why: tr("p − 1 — это −1 по модулю p. Чётная степень даёт 1, нечётная — p − 1, так что открытое значение выдаёт чётность секрета.",
        "p − 1 is −1 modulo p. An even power gives 1, an odd one gives p − 1, so a public value reveals whether the secret is even or odd."),
      deduce: tr("s = p − 1, только если A и B оба равны p − 1; иначе s = 1", "s = p − 1 only if A and B are both p − 1; otherwise s = 1"),
    },
  };
  const parity = (c, v) => (c.g !== "p-1" ? null
    : h("span", { class: "len" }, v === "1" ? tr("  (секрет чётный)", "  (even secret)") : tr("  = p − 1 (секрет нечётный)", "  = p − 1 (odd secret)")));
  const last = d.cases.find((c) => c.g === "p-1");
  const one = (v) => v === "1";

  el.append(
    h("p", {}, tr("Атакующий подменяет g на этапе согласования группы, а открытые значения A и B после этого пропускает как есть. При плохом g они и общий секрет принимают одно из одного-двух известных значений.",
      "The attacker rewrites g while the group is being negotiated and then lets the public values A and B through as they are. With a bad g, they and the shared secret can only take one or two known values.")),
    parties(d.cases.map((c) => {
      const t = info[c.g] ?? { title: `g = ${c.g}`, why: "", deduce: "" };
      return party(t.title, [
        h("p", { class: "hint", style: "margin:0 0 8px" }, t.why),
        h("div", { class: "hint" }, tr("Открытые значения в этом прогоне:", "Public values in this run:")),
        bigRow("A", c.A, parity(c, c.A)), bigRow("B", c.B, parity(c, c.B)),
        h("div", { class: "hint" }, tr("Вывод атакующего:", "What the attacker deduces:"), " ", t.deduce),
        bigRow("s", c.s_guess),
        h("div", { style: "margin-top:6px" }, verdict(c.s_correct,
          tr("совпало с s обеих сторон", "equals the s of both sides"), tr("не совпало с s сторон", "differs from the sides' s"))),
        h("div", {}, verdict(c.attacker_reads === d.message,
          tr(`прочитано: «${c.attacker_reads}»`, `read: “${c.attacker_reads}”`), tr("сообщение не прочитано", "the message was not read"))),
      ]);
    })),
    h("h3", {}, tr("g = p − 1: четыре возможных случая", "g = p − 1: the four possible cases")),
    stepTable(["A", "B", "s", ""], [
      ["1", "1", "1"], ["1", "p − 1", "1"], ["p − 1", "1", "1"], ["p − 1", "p − 1", "p − 1"],
    ].map((r, k) => {
      const here = last && k === (one(last.A) ? 0 : 2) + (one(last.B) ? 0 : 1);
      return [...r, h("span", { class: "sans" }, here ? tr("← этот прогон", "← this run") : "")];
    }), -1),
    h("p", { style: "margin-top:12px" }, tr("Секрет равен (−1) в степени a·b, поэтому p − 1 получается, только когда оба секрета нечётны. Атакующему достаточно посмотреть на A и B.",
      "The secret is (−1) to the power a·b, so it is p − 1 only when both secrets are odd. Looking at A and B is enough for the attacker.")),
  );
}
