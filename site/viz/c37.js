// Challenge 37: SRP with a zero key — A = 0, N or 2N forces the server's S to 0 whatever the password is.
import { tr, h, kv, player, verdict } from "./common.js";
import { bigRow } from "./bignum.js";
import { stepTable } from "./parties.js";

export function render(el, d) {
  const sent = (c) => `A = ${c.A}`;
  const mult = { "0": "0 · N", "N": "1 · N", "2N": "2 · N" };
  el.append(
    h("p", {}, tr("Сервер считает S = (A · vᵘ)ᵇ mod N. Число A присылает клиент, и сервер его не проверяет. Если A делится на N, всё произведение равно 0 по модулю N — при любом пароле.",
      "The server computes S = (A · vᵘ)ᵇ mod N. The number A comes from the client, and the server does not check it. If A is a multiple of N, the whole product is 0 modulo N — whatever the password is.")),
    player({
      count: d.cases.length, delay: 3000, label: (i) => sent(d.cases[i]),
      render: (i) => {
        const c = d.cases[i];
        return [
          h("ol", { class: "flow" },
            h("li", {}, tr("Клиент не знает пароля и отправляет ", "The client does not know the password and sends "),
              h("b", { class: "mono" }, sent(c)), mult[c.A] ? ` (= ${mult[c.A]})` : "", "."),
            h("li", {}, tr("Сервер подставляет A в свою формулу: ", "The server puts A into its formula: "),
              h("span", { class: "mono" }, `S = (${c.A} · vᵘ)ᵇ mod N`), ".", bigRow(tr("S у сервера", "server's S"), c.server_s)),
            h("li", {}, tr("Клиент заранее знает, что S = 0, и считает доказательство без пароля: ", "The client knows in advance that S = 0 and computes the proof without the password: "),
              h("span", { class: "mono" }, "HMAC-SHA256(SHA-256(\"0\"), salt)"), ".", kv({ HMAC: c.proof })),
            h("li", {}, tr("Сервер сравнивает со своим значением: ", "The server compares it with its own value: "),
              verdict(c.ok, tr("вход принят без пароля", "login accepted without the password"), tr("вход отклонён", "login rejected")))),
        ];
      },
    }),
    h("h3", {}, tr("Все три попытки", "All three attempts")),
    stepTable([tr("отправлено A", "A sent"), tr("S у сервера", "server's S"), tr("результат", "result")],
      d.cases.map((c) => [c.A, parseInt(c.server_s, 16) === 0 ? "0" : "≠ 0",
        h("span", { class: "sans" }, verdict(c.ok, tr("вход принят", "login accepted"), tr("вход отклонён", "login rejected")))]), -1),
    h("p", { style: "margin-top:12px" }, tr("Доказательство во всех трёх случаях одинаково: соль одна и та же, а S всегда 0. Защита — одна строка: отклонять A, если A mod N = 0.",
      "The proof is the same in all three cases: the salt is the same and S is always 0. The defence is one line: reject A when A mod N = 0.")),
  );
}
