// Challenge 44: DSA with a repeated nonce — two signatures with the same r give away k, and k gives away the key.
import { tr, h, kv, verdict } from "./common.js";
import { big, bigRow, toBig, shortHex } from "./bignum.js";
import { invmod, mod, DSA_Q } from "./set6.js";

const LETTERS = "ABCDEFGH";

export function render(el, d) {
  const sigs = d.signatures, q = DSA_Q;
  const pairOf = new Map(); // signature index -> pair number
  d.pairs.forEach(([i, j], p) => { pairOf.set(i, p); pairOf.set(j, p); });
  const num = (hex) => h("span", { class: "mono", title: hex, style: "white-space:nowrap" }, shortHex(hex)); // full value in the tooltip
  const tag = (p) => h("span", { class: "tag", style: `border-left-color:var(--series-${(p % 8) + 1})` }, `${tr("пара", "pair")} ${LETTERS[p]}`);

  // Every pair is solved again in the browser: k from the two equations, then x from either of them.
  const solved = d.pairs.map(([i, j]) => {
    const a = sigs[i], b = sigs[j];
    const k = mod((toBig(a.m) - toBig(b.m)) * invmod(mod(toBig(a.s) - toBig(b.s), q), q), q);
    const x = mod((toBig(a.s) * k - toBig(a.m)) * invmod(toBig(a.r), q), q);
    return { i, j, k: k.toString(16), x: x.toString(16) };
  });
  const used = d.pairs.findIndex(([i, j]) => i === d.used[0] && j === d.used[1]);
  const sameKey = solved.every((p) => p.x === d.x);

  el.append(
    h("p", {}, tr("В подписи DSA число r = (gᵏ mod p) mod q зависит только от nonce k — ни от сообщения, ни от ключа. Поэтому одинаковые r в двух подписях означают одинаковые k. Искать ничего не нужно: достаточно найти в списке совпадающие r.",
      "In a DSA signature the number r = (gᵏ mod p) mod q depends on the nonce k alone — not on the message, not on the key. So equal r in two signatures means equal k. Nothing has to be searched for: it is enough to spot matching r values in the list.")),
    kv({ [tr("подписей в файле", "signatures in the file")]: sigs.length, [tr("пар с одинаковым r", "pairs with the same r")]: d.pairs.length,
      [tr("подписей без пары", "signatures with no partner")]: sigs.length - pairOf.size }),
    h("div", { style: "overflow-x:auto" }, h("table", { class: "steps" },
      h("thead", {}, h("tr", {}, ["#", tr("совпадение r", "same r"), tr("сообщение", "message"), "r", "s", tr("m = H(сообщение)", "m = H(message)")].map((t) => h("th", {}, t)))),
      h("tbody", {}, sigs.map((s, i) => h("tr", { class: pairOf.has(i) ? "" : "later" },
        h("td", {}, String(i)), h("td", {}, pairOf.has(i) ? tag(pairOf.get(i)) : "—"),
        h("td", { class: "sans", style: "min-width:200px" }, s.msg), h("td", {}, num(s.r)), h("td", {}, num(s.s)), h("td", {}, num(s.m))))))),
    h("div", { class: "legend" }, h("span", {}, tr("подписи с одной меткой пары сделаны с одним и тем же k; наведите на число, чтобы увидеть его целиком",
      "signatures with the same pair tag were made with the same k; hover a number to see all of it"))),

    h("h3", {}, tr("Из двух уравнений — k", "Two equations give k")),
    h("p", {}, tr("Для обеих подписей пары верно s · k = m + x · r (mod q) с одними и теми же k, x и r. Вычитаем одно уравнение из другого: слагаемое x · r сокращается, и остаётся (s₁ − s₂) · k = m₁ − m₂. Закрытый ключ из уравнения исчез.",
      "For both signatures of a pair s · k = m + x · r (mod q) holds with the same k, x and r. Subtract one equation from the other: the term x · r cancels, leaving (s₁ − s₂) · k = m₁ − m₂. The private key has dropped out of the equation.")),
    h("div", { class: "card", style: "display:inline-block;font-size:13px;padding:10px 14px;line-height:1.9" },
      h("div", {}, "k = (m₁ − m₂) / (s₁ − s₂) mod q"), h("div", {}, "x = (s₁ · k − m₁) / r mod q")),
    h("p", { style: "margin-top:12px" }, tr(`Решение берёт первую пару, подписи ${d.used[0]} и ${d.used[1]}:`, `The solution takes the first pair, signatures ${d.used[0]} and ${d.used[1]}:`)),
    bigRow("k", d.k), bigRow(tr("x (закрытый ключ)", "x (the private key)"), d.x),
    h("div", { style: "margin-top:8px" }, verdict(used >= 0 && solved[used].k === d.k && solved[used].x === d.x,
      tr("k и x пересчитаны в браузере и совпали", "k and x recomputed in your browser — they match"), tr("пересчёт в браузере дал другие числа", "the recomputation in the browser gave different numbers"))),

    h("h3", {}, tr("Проверка на остальных парах", "Cross-check on the other pairs")),
    h("p", {}, tr("У каждой пары свой k, но ключ у всех подписей один. Если формулы верны, каждая пара должна привести к одному и тому же x. Это пересчитано в браузере:",
      "Each pair has its own k, but all signatures share one key. If the formulas are right, every pair must lead to the same x. This is recomputed in your browser:")),
    h("div", { style: "overflow-x:auto" }, h("table", { class: "steps" },
      h("thead", {}, h("tr", {}, [tr("пара", "pair"), tr("подписи", "signatures"), "k", "x"].map((t) => h("th", {}, t)))),
      h("tbody", {}, solved.map((p, n) => h("tr", {}, h("td", {}, tag(n)), h("td", {}, `${p.i}, ${p.j}`), h("td", {}, big(p.k)), h("td", {}, big(p.x))))))),
    h("div", { style: "margin-top:8px" }, verdict(sameKey, tr(`все пары (${solved.length}) дают один и тот же x`, `all ${solved.length} pairs give the same x`), tr("пары дают разные x", "the pairs give different x"))),
    h("div", {}, verdict(d.public_key_matches, tr("gˣ mod p равно открытому ключу y из условия", "gˣ mod p equals the public key y from the statement"), tr("gˣ mod p не равно y", "gˣ mod p does not equal y"))),

    h("h3", {}, tr("Отпечаток ключа", "The key fingerprint")),
    kv({ [tr("SHA-1 от x в hex", "SHA-1 of x in hex")]: d.fingerprint }),
    verdict(d.fingerprint_ok, tr("совпал с отпечатком из условия", "matches the fingerprint in the statement"), tr("не совпал с отпечатком из условия", "does not match the fingerprint in the statement")),
  );
}
