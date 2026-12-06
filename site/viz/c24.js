// Challenge 24: MT19937 as a stream cipher — a 16-bit seed is brute-forced; a time-seeded token is recognised the same way.
import { tr, h, hexBytes, cell, hex2, kv, verdict } from "./common.js";

const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));
const unknown = () => h("span", { class: "cell pad" }, h("span", { class: "x", style: "font-size:12px" }, "??"));
const SPACE = 0x10000; // number of 16-bit seeds

export function render(el, d) {
  const ct = hexBytes(d.ciphertext), pt = hexBytes(d.plaintext), p = d.prefix_len;
  const share = Math.round((d.seeds_tried / SPACE) * 100);
  el.append(
    h("h3", {}, tr("Часть 1. Что известно атакующему", "Part 1. What the attacker knows")),
    h("p", {}, tr(`Гамма — это выходы MT19937, а ключ — 16-битный seed. Известно, что текст заканчивается на ${d.known.length} букв «A». XOR шифртекста с ними даёт конец гаммы — по нему и проверяется каждый seed.`,
      `The keystream is the output of MT19937 and the key is a 16-bit seed. The plaintext is known to end with ${d.known.length} letters “A”. XORing the ciphertext with them gives the end of the keystream — every seed is tested against it.`)),
    h("div", { class: "rows" },
      h("div", { class: "lab" }, tr("шифртекст C", "ciphertext C")),
      h("div", { class: "cells" }, ct.map((b, j) => hexCell(b, j < p ? "k1" : "k3"))),
      h("div", { class: "lab" }, tr("известный текст P", "known plaintext P")),
      h("div", { class: "cells" }, ct.map((_, j) => (j < p ? unknown() : cell(d.known.charCodeAt(j - p), "k3")))),
      h("div", { class: "lab" }, tr("гамма = C ⊕ P", "keystream = C ⊕ P")),
      h("div", { class: "cells" }, ct.map((b, j) => (j < p ? unknown() : hexCell(b ^ d.known.charCodeAt(j - p), "k4"))))),
    h("div", { class: "legend" },
      h("span", {}, h("i", { style: "background:var(--series-1)" }), tr(`случайный префикс (${p} байт)`, `random prefix (${p} bytes)`)),
      h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("известный конец текста", "the known end of the plaintext")),
      h("span", {}, h("i", { style: "background:var(--series-4)" }), tr("конец гаммы, который должен дать верный seed", "the keystream tail the right seed must produce")),
      h("span", {}, "?? — ", tr("неизвестно", "unknown"))),
    h("h3", {}, tr("Перебор", "Brute force")),
    kv({ [tr("всего возможных seed", "possible seeds")]: SPACE, [tr("проверено до совпадения", "tried before the match")]: `${d.seeds_tried} (${share}%)`,
      [tr("найденный seed", "seed found")]: d.seed }),
    verdict(d.correct, tr("найденный seed совпал с настоящим", "the seed found equals the real one"), tr("найденный seed не совпал с настоящим", "the seed found differs from the real one")),
    h("div", { class: "rows", style: "margin-top:12px" },
      h("div", { class: "lab" }, tr("расшифровка", "decrypted")),
      h("div", { class: "cells" }, pt.map((b, j) => cell(b, j < p ? "k1" : "k3")))),
    h("h3", {}, tr("Часть 2. Токен сброса пароля", "Part 2. The password reset token")),
    h("p", {}, tr("Тот же приём отвечает на вопрос, не получен ли «случайный» токен из MT19937, инициализированного временем: перебираем секунды назад от «сейчас» и сравниваем первые байты гаммы с токеном.",
      "The same idea answers whether a “random” token came from MT19937 seeded with the time: walk back through the seconds from “now” and compare the first keystream bytes with the token.")),
    h("ul", { class: "cases" }, d.tokens.map((t, k) => h("li", {},
      h("div", { class: "lab", style: "font-size:12px;color:var(--text-secondary);margin-bottom:4px" },
        k === 0 ? tr("Токен A — из MT19937 с временем выдачи в роли seed", "Token A — from MT19937 seeded with the time of issue")
          : tr("Токен B — из другого источника случайных байтов", "Token B — from a different source of random bytes")),
      h("div", { class: "cells" }, hexBytes(t.token).map((b) => hexCell(b, t.seed >= 0 ? "k8" : ""))),
      h("div", { style: "margin-top:4px" }, verdict(t.seed < 0,
        tr("ни один seed за последний час не даёт такой токен", "no seed from the last hour produces this token"),
        tr(`предсказуем: это гамма MT19937 с seed ${t.seed}, то есть за ${t.now - t.seed} с до проверки`, `predictable: it is the MT19937 keystream for seed ${t.seed}, that is ${t.now - t.seed} s before the check`)))))),
    h("p", { style: "margin-top:12px" }, tr(`Время здесь виртуальное, как в челлендже 22: «сейчас» = ${d.tokens[0].now}.`, `Time is virtual here, as in challenge 22: “now” = ${d.tokens[0].now}.`)),
  );
}
