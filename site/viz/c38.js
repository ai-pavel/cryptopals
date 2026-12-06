// Challenge 38: offline dictionary attack on simplified SRP — the fake server tests words until the HMAC matches.
import { tr, h, kv, player, verdict } from "./common.js";
import { bigRow } from "./bignum.js";
import { party, parties, line } from "./parties.js";

export function render(el, d) {
  const steps = d.steps, total = steps.length;
  el.append(
    h("p", {}, tr("В упрощённом SRP число B не зависит от пароля, поэтому выдать себя за сервер может кто угодно. Атакующий сам выбирает salt, b, B и u, получает от клиента A и HMAC — и дальше клиент ему не нужен: каждое слово из словаря проверяется у себя на машине.",
      "In simplified SRP the number B does not depend on the password, so anyone can pose as the server. The attacker picks salt, b, B and u itself, receives A and the HMAC from the client — and needs the client no more: every dictionary word is tested on the attacker's own machine.")),
    parties(
      party(tr("Клиент (жертва) прислал", "The client (victim) sent"), [
        bigRow("A = gᵃ mod N", d.A),
        line(false, h("span", { class: "lab" }, "HMAC-SHA256(K, salt) = "), d.proof),
      ]),
      party(tr("Атакующий в роли сервера выбрал", "The attacker, posing as the server, chose"), [
        line(false, h("span", { class: "lab" }, "salt = "), d.salt),
        bigRow("B = gᵇ mod N", d.B),
        bigRow("u", d.u),
        h("div", { class: "hint" }, tr("и знает своё b", "and knows its own b")),
      ], "wire")),
    h("h3", {}, tr("Перебор словаря", "The dictionary scan")),
    h("p", {}, tr("Для каждого слова: x = SHA-256(salt | слово), S = (A · g^(x·u))ᵇ mod N, K = SHA-256(S). Если HMAC-SHA256(K, salt) совпал с присланным — пароль найден.",
      "For each word: x = SHA-256(salt | word), S = (A · g^(x·u))ᵇ mod N, K = SHA-256(S). If HMAC-SHA256(K, salt) equals the one received, the password is found.")),
    player({
      count: total, delay: 250, label: (i) => `«${steps[i].word}»`,
      render: (i) => {
        const s = steps[i];
        return [
          kv({ [tr("кандидат", "candidate")]: s.word, [tr("проверено слов", "words tried")]: `${i + 1} / ${d.dictionary_size}` }),
          h("div", { style: "margin-bottom:12px" }, verdict(s.match,
            tr("HMAC совпал — это пароль", "the HMAC matches — this is the password"),
            tr("HMAC не совпал — идём дальше", "the HMAC differs — on to the next word"))),
          h("div", { class: "chips" }, steps.slice(0, i + 1).map((w, k) =>
            h("span", { class: `chip ${w.match ? "hit" : ""}`, style: k === i ? "border-left-color:var(--series-2)" : "" },
              `${w.match ? "✓" : "✗"} ${w.word}`))),
          h("div", { class: "legend" }, h("span", {}, tr("✗ — не подошло, ✓ — совпадение; последнее слово в ряду — текущий кандидат",
            "✗ — no match, ✓ — match; the last word in the row is the current candidate"))),
        ];
      },
    }),
    h("h3", {}, tr("Результат", "Result")),
    kv({ [tr("найденный пароль", "password found")]: d.password, [tr("попыток", "tries")]: total,
      [tr("слов в словаре", "words in the dictionary")]: d.dictionary_size }),
    h("div", {}, verdict(d.correct, tr("совпадает с настоящим паролем клиента", "equals the client's real password"),
      tr("пароль не найден", "the password was not found"))),
  );
}
