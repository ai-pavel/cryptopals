// Challenge 39: RSA — extended Euclid for invmod(17, 3120) row by row, then a toy key and a real-sized one.
import { tr, h, hex2, kv, player, verdict } from "./common.js";
import { bigRow, toBig } from "./bignum.js";
import { stepTable, pw } from "./parties.js";

export function render(el, d) {
  const rows = d.egcd, iv = d.invmod_check, s = d.small, b = d.big;
  const mod = (x, m) => ((x % m) + m) % m;
  const sg = (v) => String(v).replace("-", "−"); // a real minus sign for negative coefficients
  const par = (v) => (v < 0 ? `(${sg(v)})` : String(v)); // negative factors go in brackets
  const row = (r) => [r.a, r.b, r.b ? r.q : "—", sg(r.x), `${mod(iv.a * r.x, iv.m)}`];
  const explain = (i) => {
    const r = rows[i];
    if (r.b === 0) {
      return tr(`b = 0 — конец. НОД равен a = ${r.a}, а в столбце x стоит ${sg(r.x)}: это и есть обратный элемент, осталось привести его по модулю: ${sg(r.x)} mod ${iv.m} = ${mod(r.x, iv.m)}.`,
        `b = 0 — the end. The gcd is a = ${r.a}, and the x column holds ${sg(r.x)}: that is the inverse, it only has to be reduced: ${sg(r.x)} mod ${iv.m} = ${mod(r.x, iv.m)}.`);
    }
    const rem = r.a - r.q * r.b;
    const base = tr(`Делим a на b: ${r.a} = ${r.q} · ${r.b} + ${rem}. Следующая строка — пара (${r.b}, ${rem}).`,
      `Divide a by b: ${r.a} = ${r.q} · ${r.b} + ${rem}. The next row is the pair (${r.b}, ${rem}).`);
    return r.q === 0 ? `${base} ${tr("Частное 0: первый шаг просто меняет числа местами.", "The quotient is 0: the first step merely swaps the numbers.")}` : base;
  };
  const textHex = Array.from(d.decrypted, (c) => hex2(c.charCodeAt(0))).join("");
  const m = toBig(b.m), n = toBig(b.n);

  el.append(
    h("h3", {}, tr(`Обратный элемент: invmod(${iv.a}, ${iv.m})`, `The modular inverse: invmod(${iv.a}, ${iv.m})`)),
    h("p", {}, tr(`Нужно число d, для которого ${iv.a} · d даёт остаток 1 при делении на ${iv.m}. Расширенный алгоритм Евклида ищет НОД делением с остатком и попутно ведёт столбец x так, что в каждой строке ${iv.a} · x ≡ a (mod ${iv.m}). Когда a доходит до 1, x и есть ответ.`,
      `We need a number d such that ${iv.a} · d leaves remainder 1 when divided by ${iv.m}. Extended Euclid finds the gcd by repeated division and keeps a column x such that in every row ${iv.a} · x ≡ a (mod ${iv.m}). When a reaches 1, x is the answer.`)),
    player({
      count: rows.length, delay: 2000, label: (i) => `a = ${rows[i].a}, b = ${rows[i].b}`,
      render: (i) => [
        stepTable(["a", "b", tr("q = a div b", "q = a div b"), "x", `${iv.a} · x mod ${iv.m}`], rows.slice(0, i + 1).map(row), i, "num"),
        h("p", { style: "margin-top:12px" }, explain(i)),
        i > 1 ? h("p", {}, tr(`Новый x = x двумя строками выше − q строкой выше · x строкой выше = ${sg(rows[i - 2].x)} − ${rows[i - 1].q} · ${par(rows[i - 1].x)} = ${sg(rows[i].x)}.`,
          `New x = x two rows up − q one row up · x one row up = ${sg(rows[i - 2].x)} − ${rows[i - 1].q} · ${par(rows[i - 1].x)} = ${sg(rows[i].x)}.`)) : null,
        h("div", { class: "legend" }, h("span", {}, tr("последний столбец всегда равен a — это проверка строки", "the last column always equals a — it is the check of the row"))),
      ],
    }),
    kv({ [`invmod(${iv.a}, ${iv.m})`]: iv.result, [tr("ожидалось (из условия)", "expected (from the statement)")]: iv.expected,
      [tr("проверка", "check")]: `${iv.a} · ${iv.result} mod ${iv.m} = ${mod(iv.a * iv.result, iv.m)}` }),
    h("div", {}, verdict(iv.result === iv.expected, tr("совпало с числом из условия", "matches the number in the statement"), tr("не совпало", "mismatch"))),

    h("h3", {}, tr("Игрушечный ключ", "A toy key")),
    kv({ p: s.p, q: s.q, "n = p · q": s.n, "et = (p − 1)(q − 1)": s.et, e: s.e, "d = invmod(e, et)": s.d,
      "e · d mod et": mod(s.e * s.d, s.et) }),
    h("p", {}, tr("Открытый ключ — пара [e, n], закрытый — [d, n]. Шифрование и расшифровка — по одному возведению в степень:",
      "The public key is the pair [e, n], the private key is [d, n]. Encryption and decryption are one exponentiation each:")),
    h("div", { class: "card", style: "display:inline-block;line-height:1.9;font-size:13px" },
      h("div", {}, "c = ", pw("m", "e"), " mod n = ", pw(s.m, s.e), ` mod ${s.n} = ${s.c}`),
      h("div", {}, "m = ", pw("c", "d"), " mod n = ", pw(s.c, s.d), ` mod ${s.n} = ${s.back}`)),
    h("div", { style: "margin-top:8px" }, verdict(s.back === s.m, tr(`после расшифровки снова ${s.m}`, `decryption gives ${s.m} back`), tr("расшифровка дала другое число", "decryption gave a different number"))),

    h("h3", {}, tr("Ключ настоящего размера: два простых по 256 бит", "A real-sized key: two 256-bit primes")),
    h("p", {}, tr("Нажмите на число, чтобы увидеть его целиком. Строка превращается в число самым простым способом: её байты читаются как одна длинная шестнадцатеричная запись.",
      "Click a number to see all of it. The string becomes a number in the simplest way: its bytes are read as one long hexadecimal numeral.")),
    bigRow("p", b.p), bigRow("q", b.q), bigRow("n = p · q", b.n), bigRow("e", b.e.toString(16)), bigRow("d", b.d),
    bigRow(tr("m (текст как число)", "m (the text as a number)"), b.m), bigRow("c = m³ mod n", b.c),
    h("div", { style: "margin-top:8px" }, verdict((m * m * m) % n === toBig(b.c),
      tr("m³ mod n = c (пересчитано в браузере)", "m³ mod n = c (recomputed in your browser)"), tr("m³ mod n ≠ c", "m³ mod n ≠ c"))),
    h("h3", {}, tr("Расшифровано: cᵈ mod n", "Decrypted: cᵈ mod n")),
    h("pre", { class: "text" }, d.decrypted),
    h("div", {}, verdict(textHex === b.m, tr("байты текста совпадают с числом m", "the bytes of the text equal the number m"),
      tr("текст не совпал с m", "the text does not match m"))),
  );
}
