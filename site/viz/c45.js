// Challenge 45: DSA parameter tampering — with g = 0 or g = p + 1 a signature no longer depends on the message.
import { tr, h, verdict } from "./common.js";
import { bigRow } from "./bignum.js";

export function render(el, d) {
  const z = d.g_zero, o = d.g_p_plus_1;
  const perMessage = (flags, okText, badText) => h("ul", { class: "cases", style: "gap:4px;margin:6px 0 0" },
    d.messages.map((m, i) => h("li", {}, h("span", { class: "mono" }, `"${m}"`), " — ", flags[i] ? okText() : badText())));
  const forgedOk = () => h("span", { class: "bad" }, `✗ ${tr("подпись принята", "the signature is accepted")}`);
  const refused = () => h("span", { class: "good" }, `✓ ${tr("подпись отклонена", "the signature is rejected")}`);
  const total = z.accepts.length + o.accepts.length, forged = [...z.accepts, ...o.accepts].filter(Boolean).length;
  const card = (title, ...body) => h("div", { class: "party" }, h("h4", {}, title), body);

  el.append(
    h("p", {}, tr("Проверка подписи DSA вычисляет v = (g^u₁ · y^u₂ mod p) mod q и сравнивает v с r. Число u₁ зависит от хеша сообщения, u₂ — нет. Если атакующему позволено выбрать порождающий элемент g, он может сделать так, чтобы g^u₁ ни на что не влияло, — и тогда сообщение в проверке не участвует.",
      "DSA verification computes v = (g^u₁ · y^u₂ mod p) mod q and compares v with r. The number u₁ depends on the message hash, u₂ does not. If the attacker is allowed to choose the generator g, they can make g^u₁ irrelevant — and then the message plays no part in the check.")),

    h("h3", {}, "g = 0"),
    h("p", {}, tr("Ноль в любой степени — ноль. Открытый ключ y = gˣ равен 0, и r = gᵏ тоже 0, каким бы ни было k. При проверке v тоже получается 0, то есть v = r для любого сообщения. Подпись ниже сделана для первого сообщения.",
      "Zero to any power is zero. The public key y = gˣ is 0, and r = gᵏ is 0 as well, whatever k is. In verification v also comes out as 0, so v = r for any message. The signature below was made for the first message.")),
    bigRow("y", z.y), bigRow("r", z.r), bigRow("s", z.s),
    h("div", { class: "parties" },
      card(tr("Проверяющий без проверки 0 < r < q", "A verifier without the 0 < r < q check"), perMessage(z.accepts, forgedOk, refused)),
      card(tr("Проверяющий по стандарту: 0 < r < q", "A verifier that follows the standard: 0 < r < q"), perMessage(z.strict_accepts, forgedOk, refused))),
    h("p", {}, tr("Стандарт требует отклонять r = 0, и такой проверки хватает против g = 0. Наша функция подписи тоже отказалась бы выдать r = 0; для этой демонстрации проверка в ней отключена.",
      "The standard requires r = 0 to be rejected, and that check is enough against g = 0. Our signing function would also refuse to output r = 0; the check is switched off for this demonstration.")),

    h("h3", {}, "g = p + 1"),
    h("p", {}, tr("По модулю p число p + 1 — это просто 1, а единица в любой степени — единица. Множитель g^u₁ пропадает, и остаётся v = (y^(r/s) mod p) mod q. Берём любое z и строим «волшебную» подпись: r = (yᶻ mod p) mod q, s = r / z mod q. Тогда r/s = z и v = r — без закрытого ключа и для любого сообщения.",
      "Modulo p the number p + 1 is just 1, and one to any power is one. The factor g^u₁ disappears, leaving v = (y^(r/s) mod p) mod q. Take any z and build the “magic” signature: r = (yᶻ mod p) mod q, s = r / z mod q. Then r/s = z and v = r — with no private key and for any message.")),
    bigRow("y", o.y), bigRow(tr("z (любое)", "z (arbitrary)"), o.z), bigRow("r = (yᶻ mod p) mod q", o.r), bigRow("s = r / z mod q", o.s),
    h("div", { class: "parties" },
      card(tr("Проверяющий по стандарту: 0 < r < q", "A verifier that follows the standard: 0 < r < q"), perMessage(o.accepts, forgedOk, refused))),
    h("p", {}, tr("Здесь r и s не равны нулю, поэтому проверка диапазона не помогает. В этом прогоне ключ тоже был создан с g = p + 1, так что y = 1 и r = 1; формула работает и для любого другого y, но трасса показывает только этот случай.",
      "Here r and s are non-zero, so the range check does not help. In this run the key was also generated with g = p + 1, so y = 1 and r = 1; the formula works for any other y too, but the trace shows only this case.")),
    h("div", {}, verdict(!z.strict_accepts.some(Boolean),
      tr(`итог: принято подделок — ${forged} из ${total}; g = 0 останавливает проверка r, а g = p + 1 — только проверка самих параметров (1 < g < p)`,
        `summary: ${forged} of ${total} forgeries accepted; g = 0 is stopped by the r check, g = p + 1 only by checking the parameters themselves (1 < g < p)`),
      tr("проверка диапазона r не остановила g = 0", "the range check on r did not stop g = 0"))),
  );
}
