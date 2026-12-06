// Challenge 34: man-in-the-middle on Diffie–Hellman — both public values are replaced with p, so s = 0.
import { tr, h, kv, player, verdict } from "./common.js";
import { party, parties, line, pw, stepTable } from "./parties.js";

// SHA-1 of the empty string, first 16 bytes: the number 0 is encoded as zero bytes before hashing.
const ZERO_KEY = "da39a3ee5e6b4b0d3255bfef95601890";

export function render(el, d) {
  const who = { A: tr("Алиса", "Alice"), B: tr("Боб", "Bob"), M: tr("Атакующий M", "Attacker M") };
  const noteText = {
    real_public: tr("настоящее значение; перехвачено", "the real value; intercepted"),
    replaced: tr("подмена: вместо открытого значения стоит p", "replaced: p stands in for the public value"),
    relayed: tr("передано без изменений; M читает по пути", "relayed unchanged; M reads it on the way"),
  };
  const route = (m) => (m.note === "relayed" ? `${m.from} → M → ${m.to}` : `${m.from} → ${m.to}`);
  const explain = [
    tr("Алиса отправляет параметры и своё открытое значение A. До Боба сообщение не доходит — его получает M.",
      "Alice sends the parameters and her public value A. The message never reaches Bob — M receives it."),
    tr("M пересылает Бобу те же p и g, но вместо A ставит само p. Боб считает s = pᵇ mod p, а любая степень p делится на p — получается 0.",
      "M forwards the same p and g to Bob but puts p itself in place of A. Bob computes s = pᵇ mod p, and every power of p is divisible by p — the result is 0."),
    tr("Боб отвечает своим настоящим открытым значением B. Его тоже перехватывает M.",
      "Bob answers with his real public value B. M intercepts that too."),
    tr("Алисе вместо B приходит p. Она считает s = pᵃ mod p = 0. Теперь у обеих сторон один и тот же «секрет», и M знает его, не зная ни a, ни b.",
      "Alice receives p instead of B. She computes s = pᵃ mod p = 0. Both sides now hold the same “secret”, and M knows it without knowing a or b."),
    tr("Алиса шифрует сообщение ключом SHA-1(s)[0:16]. M выводит тот же ключ из s = 0, расшифровывает и передаёт пакет дальше нетронутым.",
      "Alice encrypts her message under the key SHA-1(s)[0:16]. M derives the same key from s = 0, decrypts, and passes the packet on untouched."),
    tr("Боб расшифровывает, шифрует тот же текст заново со свежим IV и отправляет обратно. M читает и этот пакет.",
      "Bob decrypts, re-encrypts the same text with a fresh IV and sends it back. M reads this packet as well."),
    tr("Итог: обмен выглядит успешным для обеих сторон, но их общий секрет равен нулю и известен атакующему.",
      "The outcome: the exchange looks successful to both sides, yet their shared secret is zero and known to the attacker."),
  ];
  const n = d.log.length;
  const packet = (hex) => kv({ [tr("шифртекст", "ciphertext")]: hex.slice(0, -32), [tr("IV (дописан в конец)", "IV (appended)")]: hex.slice(-32) });
  const labels = d.log.map(route).concat(tr("итог", "outcome"));

  el.append(
    h("p", {}, tr("Сети здесь нет: стороны — объекты в одной программе, а атакующий стоит между их вызовами. Каждый шаг — одно сообщение.",
      "There is no network here: the parties are objects in one program and the attacker sits between their calls. Each step is one message.")),
    player({
      count: n + 1, delay: 2500, label: (i) => labels[i],
      render: (i) => [
        h("p", {}, explain[i] ?? ""),
        stepTable([tr("кто → кому", "from → to"), tr("что отправлено", "what is sent"), tr("пометка", "remark")],
          d.log.map((m) => [route(m), m.what, h("span", { class: "sans" }, noteText[m.note] ?? m.note)]), i < n ? i : -1),
        parties(
          party(who.A, [
            line(i === 0, tr("свой секрет a", "own secret a")),
            i >= 3 ? line(i === 3, tr("получено «B» = p", "received “B” = p")) : null,
            i >= 3 ? line(i === 3, "s = ", pw("p", "a"), ` mod p = ${d.s_alice}`) : null,
            i >= 5 ? line(i === 5, tr(`эхо: «${d.echo_received}»`, `echo: “${d.echo_received}”`)) : null,
          ]),
          party(who.M, [
            i >= 0 ? line(i === 0, tr("перехвачено A", "intercepted A")) : null,
            i >= 2 ? line(i === 2, tr("перехвачено B", "intercepted B")) : null,
            i >= 3 ? line(i === 3, tr("знает: s = 0 у обеих сторон", "knows: s = 0 on both sides")) : null,
            i >= 4 ? line(i === 4, tr(`прочитано от Алисы: «${d.attacker_reads_a}»`, `read from Alice: “${d.attacker_reads_a}”`)) : null,
            i >= 5 ? line(i === 5, tr(`прочитано от Боба: «${d.attacker_reads_b}»`, `read from Bob: “${d.attacker_reads_b}”`)) : null,
          ], "wire"),
          party(who.B, [
            i >= 1 ? line(i === 1, tr("свой секрет b", "own secret b")) : h("div", { class: "hint" }, tr("пока ничего", "nothing yet")),
            i >= 1 ? line(i === 1, tr("получено «A» = p", "received “A” = p")) : null,
            i >= 1 ? line(i === 1, "s = ", pw("p", "b"), ` mod p = ${d.s_bob}`) : null,
            i >= 4 ? line(i === 4, tr(`расшифровано: «${d.attacker_reads_a}»`, `decrypted: “${d.attacker_reads_a}”`)) : null,
          ])),
        i === 4 ? [h("h3", {}, tr("Пакет Алисы", "Alice's packet")), packet(d.packet_a)] : null,
        i === 5 ? [h("h3", {}, tr("Пакет Боба", "Bob's packet")), packet(d.packet_b)] : null,
        i === n ? [
          kv({ [tr("s у Алисы", "Alice's s")]: d.s_alice, [tr("s у Боба", "Bob's s")]: d.s_bob,
            [tr("ключ = SHA-1(пустая строка)[0:16]", "key = SHA-1(empty string)[0:16]")]: ZERO_KEY }),
          h("ul", { class: "cases" },
            h("li", {}, verdict(d.s_alice === 0 && d.s_bob === 0, tr("обе стороны держат s = 0", "both sides hold s = 0"), tr("секрет не обнулён", "the secret is not zero"))),
            h("li", {}, verdict(d.public_differ, tr("настоящие A и B различны и до адресатов не дошли", "the real A and B differ and never reached their addressees"),
              tr("открытые значения совпали", "the public values coincide"))),
            h("li", {}, verdict(d.attacker_reads_a === d.echo_received && d.attacker_reads_b === d.echo_received,
              tr(`атакующий прочитал оба сообщения: «${d.attacker_reads_a}»`, `the attacker read both messages: “${d.attacker_reads_a}”`),
              tr("атакующий не смог прочитать сообщения", "the attacker could not read the messages")))),
          h("p", { style: "margin-top:12px" }, tr("Число 0 перед хешированием записывается как пустая строка байтов, поэтому ключ — это просто начало SHA-1 от пустой строки: константа, которую может вычислить кто угодно.",
            "Before hashing, the number 0 is written as an empty byte string, so the key is simply the start of SHA-1 of the empty string: a constant anyone can compute.")),
        ].flat() : null,
      ].flat().filter(Boolean),
    }),
  );
}
