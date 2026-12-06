// Challenge 40: e = 3 broadcast attack — three (n, c) pairs, the CRT combination, a cube root, the text.
import { tr, h, hexBytes, cell, player, verdict } from "./common.js";
import { bigRow, toBig, bitLen } from "./bignum.js";
import { party, parties } from "./parties.js";

export function render(el, d) {
  const cap = d.captured, cube = toBig(d.cube), root = toBig(d.root);
  const product = cap.reduce((acc, k) => acc * toBig(k.n), 1n);
  const productHex = product.toString(16);
  const residuesOk = cap.every((k) => cube % toBig(k.n) === toBig(k.c));
  const names = [tr("перехват", "capture"), tr("склейка по КТО", "CRT combination"), tr("кубический корень", "cube root"), tr("текст", "text")];
  const stages = [
    () => [
      h("p", {}, tr("Одно и то же сообщение m зашифровано для трёх получателей, у каждого свой модуль n и общий показатель e = 3. Атакующий видит только открытые ключи и шифртексты cᵢ = m³ mod nᵢ.",
        "The same message m is encrypted for three recipients, each with its own modulus n and the common exponent e = 3. The attacker sees only the public keys and the ciphertexts cᵢ = m³ mod nᵢ.")),
      parties(cap.map((k, i) => party(tr(`Получатель ${i}`, `Recipient ${i}`), [bigRow(`n${i}`, k.n), bigRow(`c${i}`, k.c)]))),
    ],
    () => [
      h("p", {}, tr("Три остатка одного и того же числа m³ по трём разным модулям. Китайская теорема об остатках восстанавливает по ним единственное число меньше N = n₀ · n₁ · n₂. Для каждой пары берётся Mᵢ = N / nᵢ и слагаемое cᵢ · Mᵢ · invmod(Mᵢ, nᵢ); сумма берётся по модулю N.",
        "Three remainders of one and the same number m³ modulo three different moduli. The Chinese Remainder Theorem rebuilds from them the only such number below N = n₀ · n₁ · n₂. For each pair take Mᵢ = N / nᵢ and the term cᵢ · Mᵢ · invmod(Mᵢ, nᵢ); the sum is taken modulo N.")),
      bigRow("N = n₀ · n₁ · n₂", productHex),
      d.terms.map((t, i) => bigRow(tr(`слагаемое ${i} (mod N)`, `term ${i} (mod N)`), t)),
      bigRow(tr("сумма mod N", "sum mod N"), d.cube),
      h("div", { style: "margin-top:8px" }, verdict(residuesOk,
        tr("результат даёт остаток cᵢ по каждому nᵢ (пересчитано в браузере)", "the result leaves remainder cᵢ modulo every nᵢ (recomputed in your browser)"),
        tr("остатки не сходятся", "the remainders do not match"))),
      h("p", { style: "margin-top:8px" }, tr(`Результат занимает ${bitLen(d.cube)} бит, а N — ${bitLen(productHex)}: m³ меньше N, значит, найдено само m³, а не его остаток.`,
        `The result takes ${bitLen(d.cube)} bits while N takes ${bitLen(productHex)}: m³ is smaller than N, so this is m³ itself, not a remainder of it.`)),
    ],
    () => [
      h("p", {}, tr("Осталась школьная арифметика: обычный целочисленный кубический корень, без всяких модулей. Он ищется делением отрезка пополам.",
        "What remains is school arithmetic: an ordinary integer cube root, with no modulus involved. It is found by binary search.")),
      bigRow("m³", d.cube), bigRow("m = ∛(m³)", d.root),
      h("div", { style: "margin-top:8px" }, verdict(d.exact && root * root * root === cube,
        tr("корень точный: m · m · m равно результату КТО (пересчитано в браузере)", "the root is exact: m · m · m equals the CRT result (recomputed in your browser)"),
        tr("корень не точный", "the root is not exact"))),
    ],
    () => {
      const bytes = hexBytes(d.root.length % 2 ? `0${d.root}` : d.root);
      return [
        h("p", {}, tr("Число m — это байты сообщения, записанные подряд. Читаем их обратно как текст.",
          "The number m is the bytes of the message written one after another. Read them back as text.")),
        h("div", { class: "cells" }, bytes.map((b) => cell(b))),
        h("pre", { class: "text" }, d.message),
        h("div", {}, verdict(d.exact, tr("сообщение восстановлено без единого закрытого ключа", "the message is recovered without a single private key"),
          tr("сообщение не восстановлено", "the message was not recovered"))),
      ];
    },
  ];
  el.append(player({ count: stages.length, delay: 3000, label: (i) => names[i], render: (i) => stages[i]().flat() }));
}
