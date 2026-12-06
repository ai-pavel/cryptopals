// Challenge 36: Secure Remote Password — the handshake step by step for a correct and a wrong password.
import { tr, h, kv, player, verdict } from "./common.js";
import { bigRow } from "./bignum.js";
import { party, parties, line } from "./parties.js";

export function render(el, d) {
  const names = [tr("регистрация", "registration"), "C → S: I, A", "S → C: salt, B", tr("обе стороны считают S", "both sides compute S"),
    tr("доказательство", "proof")];
  const notes = [
    tr("Заранее, один раз: сервер получает пароль, вычисляет x = SHA-256(salt | пароль) и v = gˣ mod N. Хранит он только salt и v; ни пароль, ни x не сохраняются.",
      "Once, in advance: the server gets the password, computes x = SHA-256(salt | password) and v = gˣ mod N. It keeps only salt and v; neither the password nor x is stored."),
    tr("Клиент выбирает случайное a и отправляет свой адрес I и A = gᵃ mod N — как в обмене Диффи — Хеллмана.",
      "The client picks a random a and sends its email I and A = gᵃ mod N — exactly as in Diffie–Hellman."),
    tr("Сервер выбирает случайное b и отвечает солью и числом B = k·v + gᵇ mod N (k = 3). В B подмешан v, поэтому без пароля из него не извлечь gᵇ.",
      "The server picks a random b and answers with the salt and B = k·v + gᵇ mod N (k = 3). The verifier v is mixed into B, so gᵇ cannot be extracted from it without the password."),
    tr("Обе стороны считают u = SHA-256(A | B). Клиент получает S из пароля: (B − k·gˣ)^(a + u·x) mod N. Сервер — из v: (A·vᵘ)ᵇ mod N. При верном пароле это одно и то же число.",
      "Both sides compute u = SHA-256(A | B). The client derives S from the password: (B − k·gˣ)^(a + u·x) mod N. The server derives it from v: (A·vᵘ)ᵇ mod N. With the right password these are the same number."),
    tr("Клиент не отправляет S, а доказывает, что знает его: шлёт HMAC-SHA256(K, salt), где K = SHA-256(S). Сервер считает то же самое из своего S и сравнивает.",
      "The client does not send S; it proves knowledge of it by sending HMAC-SHA256(K, salt) with K = SHA-256(S). The server computes the same from its own S and compares."),
  ];
  const column = (title, r, i) => party(title, [
    i >= 1 ? bigRow("C → S: A", r.A) : h("div", { class: "hint" }, tr("вход ещё не начат", "the login has not started yet")),
    i >= 2 ? line(false, h("span", { class: "lab" }, "S → C: salt = "), r.salt) : null,
    i >= 2 ? bigRow("S → C: B", r.B) : null,
    i >= 3 ? bigRow(tr("S у клиента", "client's S"), r.client_s) : null,
    i >= 3 ? bigRow(tr("S у сервера", "server's S"), r.server_s) : null,
    i >= 3 ? h("div", { style: "margin:4px 0" }, verdict(r.client_s === r.server_s,
      tr("значения S совпали", "the S values agree"), tr("значения S разные", "the S values differ"))) : null,
    i >= 4 ? line(false, h("span", { class: "lab" }, "C → S: HMAC = "), r.proof) : null,
    i >= 4 ? h("div", { style: "margin-top:4px" }, verdict(r.ok,
      tr("сервер отвечает «OK»", "the server answers “OK”"), tr("сервер отклоняет вход", "the server rejects the login"))) : null,
  ]);

  el.append(
    h("p", {}, tr("Один и тот же сервер принимает две попытки входа: с верным паролем и с неверным. Сеть не используется — клиент и сервер живут в одной программе.",
      "One and the same server takes two login attempts: with the correct password and with a wrong one. No network is involved — client and server live in one program.")),
    player({
      count: 5, delay: 3000, label: (i) => names[i],
      render: (i) => [
        h("p", {}, notes[i]),
        party(tr("Что хранит сервер", "What the server stores"), [
          line(false, h("span", { class: "lab" }, "I = "), d.email),
          line(false, h("span", { class: "lab" }, "salt = "), d.good.salt),
          bigRow("v = gˣ mod N", d.verifier),
        ], "wire"),
        parties(
          column(tr("Попытка 1: верный пароль", "Attempt 1: correct password"), d.good, i),
          column(tr("Попытка 2: неверный пароль", "Attempt 2: wrong password"), d.bad, i)),
      ],
    }),
    h("h3", {}, tr("Итог", "Outcome")),
    kv({ [tr("верный пароль", "correct password")]: d.good.ok ? "OK" : tr("отказ", "rejected"),
      [tr("неверный пароль", "wrong password")]: d.bad.ok ? "OK" : tr("отказ", "rejected") }),
    h("div", {}, verdict(d.good.ok && !d.bad.ok,
      tr("сервер пустил только того, кто знает пароль", "the server let in only the one who knows the password"),
      tr("протокол сработал неправильно", "the protocol misbehaved"))),
  );
}
