// Challenge 33: Diffie–Hellman — the toy exchange step by step, then the 1536-bit run in summary.
import { tr, h, kv, player, verdict } from "./common.js";
import { bigRow } from "./bignum.js";
import { party, parties, line, pw } from "./parties.js";

export function render(el, d) {
  const s = d.small, b = d.big;
  const alice = tr("Алиса (втайне)", "Alice (in private)"), bob = tr("Боб (втайне)", "Bob (in private)");
  const wire = tr("Открытый канал (видят все)", "Public channel (everyone sees it)");
  const names = [tr("параметры", "parameters"), tr("секрет Алисы", "Alice's secret"), tr("секрет Боба", "Bob's secret"),
    tr("обмен", "exchange"), tr("общий секрет", "shared secret")];
  const notes = [
    tr("Стороны открыто договариваются о простом числе p и основании g. Скрывать их не нужно.",
      "The two sides agree, in the open, on a prime p and a base g. Neither needs to be hidden."),
    tr("Алиса выбирает случайный секрет a и вычисляет открытое значение A = gᵃ mod p. Секрет никуда не отправляется.",
      "Alice picks a random secret a and computes her public value A = gᵃ mod p. The secret is never sent."),
    tr("Боб делает то же самое со своим секретом b.", "Bob does the same with his own secret b."),
    tr("Стороны обмениваются открытыми значениями. Посторонний видит p, g, A и B — но не a и не b.",
      "The sides exchange the public values. An outsider sees p, g, A and B — but neither a nor b."),
    tr("Каждый возводит чужое открытое значение в степень своего секрета. Получается одно и то же число, потому что (gᵇ)ᵃ = (gᵃ)ᵇ = gᵃᵇ.",
      "Each raises the other's public value to the power of its own secret. The result is the same number, because (gᵇ)ᵃ = (gᵃ)ᵇ = gᵃᵇ."),
  ];
  el.append(
    h("p", {}, tr("Сначала обмен с игрушечными числами из условия — их можно проверить на бумаге. Тот же расчёт с настоящими числами показан ниже.",
      "First the exchange with the toy numbers from the statement — small enough to check on paper. The same computation with real-sized numbers follows below.")),
    player({
      count: 5, delay: 2500, label: (i) => names[i],
      render: (i) => [
        h("p", {}, notes[i]),
        parties(
          party(alice, [
            i >= 1 ? line(i === 1, `a = ${s.a}`) : null,
            i >= 1 ? line(i === 1, "A = ", pw("g", "a"), " mod p = ", pw(s.g, s.a), ` mod ${s.p} = ${s.A}`) : null,
            i >= 3 ? line(i === 3, tr(`получено B = ${s.B}`, `received B = ${s.B}`)) : null,
            i >= 4 ? line(true, "s = ", pw("B", "a"), " mod p = ", pw(s.B, s.a), ` mod ${s.p} = ${s.s_alice}`) : null,
            i < 1 ? h("div", { class: "hint" }, tr("пока ничего", "nothing yet")) : null,
          ]),
          party(wire, [
            line(i === 0, `p = ${s.p}`), line(i === 0, `g = ${s.g}`),
            i >= 3 ? line(i === 3, `A = ${s.A}  →`) : null,
            i >= 3 ? line(i === 3, `←  B = ${s.B}`) : null,
          ], "wire"),
          party(bob, [
            i >= 2 ? line(i === 2, `b = ${s.b}`) : null,
            i >= 2 ? line(i === 2, "B = ", pw("g", "b"), " mod p = ", pw(s.g, s.b), ` mod ${s.p} = ${s.B}`) : null,
            i >= 3 ? line(i === 3, tr(`получено A = ${s.A}`, `received A = ${s.A}`)) : null,
            i >= 4 ? line(true, "s = ", pw("A", "b"), " mod p = ", pw(s.A, s.b), ` mod ${s.p} = ${s.s_bob}`) : null,
            i < 2 ? h("div", { class: "hint" }, tr("пока ничего", "nothing yet")) : null,
          ])),
        i === 4 ? h("div", {}, verdict(s.s_alice === s.s_bob,
          tr(`обе стороны получили s = ${s.s_alice}`, `both sides arrived at s = ${s.s_alice}`),
          tr("секреты не совпали", "the secrets differ"))) : null,
        i === 4 && (s.s_alice === s.A || s.s_alice === s.B) ? h("p", { style: "margin-top:8px" },
          tr(`То, что s совпало с одним из открытых значений, — случайность маленьких чисел: по модулю ${s.p} возможных значений всего ${s.p - 1}.`,
            `That s equals one of the public values is an accident of small numbers: modulo ${s.p} there are only ${s.p - 1} possible values.`)) : null,
        i === 4 ? h("p", { style: "margin-top:8px" },
          tr(`При p = ${s.p} посторонний найдёт a простым перебором показателей. При p длиной 1536 бит такой перебор невозможен — на этом и держится обмен.`,
            `With p = ${s.p} an outsider finds a by simply trying every exponent. With a 1536-bit p that search is out of reach — which is what the exchange relies on.`)) : null,
      ],
    }),
    h("h3", {}, tr("То же с настоящими числами: p длиной 1536 бит, g = 2", "The same with real-sized numbers: a 1536-bit p, g = 2")),
    h("p", {}, tr("Числа показаны сокращённо: начало, конец и длина в битах. Нажмите на число, чтобы увидеть его целиком.",
      "The numbers are shortened: the first and last digits and the length in bits. Click a number to see all of it.")),
    parties(
      party(alice, [bigRow("a", b.a), bigRow("s = Bᵃ mod p", b.s_alice)]),
      party(wire, [bigRow("p", b.p), bigRow("g", b.g), bigRow("A", b.A), bigRow("B", b.B)], "wire"),
      party(bob, [bigRow("b", b.b), bigRow("s = Aᵇ mod p", b.s_bob)])),
    h("div", {}, verdict(d.match && b.s_alice === b.s_bob,
      tr("общий секрет совпал у обеих сторон (и в игрушечном, и в большом обмене)", "the shared secret is the same on both sides (in the toy and in the big exchange)"),
      tr("секреты не совпали", "the secrets differ"))),
    h("h3", {}, tr("Из секрета — ключ", "From the secret to a key")),
    h("p", {}, tr("Само число s ключом не служит: его хешируют и берут первые 16 байт — 128 бит ключевого материала.",
      "The number s is not used as a key directly: it is hashed and the first 16 bytes are kept — 128 bits of key material.")),
    kv({ "SHA-1(s)[0:16]": d.key }),
  );
}
