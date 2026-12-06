// Challenge 43: DSA key recovery from a known nonce — the nonce is below 2^16, so it is found by trying them all.
import { tr, h, kv, verdict } from "./common.js";
import { bigRow, toBig } from "./bignum.js";
import { invmod, mod, meter, DSA_Q } from "./set6.js";

// The signature given in the statement (decimal there).
const R = 548099063082341131477253921760299949438196259240n;
const S = 857042759984254168557880549501802188789837994940n;
const LIMIT = 65535; // nonces tried at most: 1 … 2^16 − 1

export function render(el, d) {
  const o = d.own, k = BigInt(d.k), hash = toBig(d.digest);
  const x = mod((S * k - hash) * invmod(R, DSA_Q), DSA_Q);
  const frac = (top, bottom) => h("span", { style: "display:inline-flex;flex-direction:column;vertical-align:middle;text-align:center;margin:0 4px" },
    h("span", { style: "border-bottom:1px solid currentColor;padding:0 6px" }, top), h("span", {}, bottom));

  el.append(
    h("p", {}, tr("Подпись DSA — пара чисел (r, s). Для каждой подписи берётся новое секретное случайное число k (nonce): r = (gᵏ mod p) mod q, s = (H + x · r) / k mod q, где x — закрытый ключ, а H — хеш сообщения. В уравнении для s два неизвестных, x и k. Стоит узнать k — и x находится одним делением.",
      "A DSA signature is a pair of numbers (r, s). Every signature uses a fresh secret random number k (the nonce): r = (gᵏ mod p) mod q, s = (H + x · r) / k mod q, where x is the private key and H is the hash of the message. The equation for s has two unknowns, x and k. Learn k, and x follows by a single division.")),

    h("h3", {}, tr("Сначала проверяем собственный DSA", "First, check our own DSA")),
    h("p", {}, tr("Подписываем строку «hello, DSA» своим ключом и своим k, затем проверяем подпись и формулу восстановления ключа на числах, которые знаем сами.",
      "We sign the string “hello, DSA” with our own key and our own k, then check the signature and the key-recovery formula on numbers we know ourselves.")),
    bigRow("r", o.r), bigRow("s", o.s),
    h("div", { style: "margin-top:8px" }, verdict(o.valid, tr("подпись принята", "the signature verifies"), tr("подпись не принята — в DSA ошибка", "the signature does not verify — the DSA code is wrong"))),
    h("div", {}, verdict(!o.tampered_valid, tr("для изменённого хеша та же подпись отклонена", "the same signature is rejected for a changed hash"), tr("подпись принята для изменённого хеша", "the signature verifies for a changed hash"))),
    h("div", {}, verdict(o.key_from_known_nonce, tr("по известному k формула возвращает наш закрытый ключ", "with the known k the formula returns our private key"), tr("формула вернула другой ключ", "the formula returned a different key"))),

    h("h3", {}, tr("Атака: k меньше 2¹⁶", "The attack: k is below 2¹⁶")),
    h("p", {}, tr("Число r зависит только от k. Поэтому каждое k можно проверить, не зная ключа: считаем gᵏ mod p mod q и сравниваем с r из подписи. Кандидаты идут подряд, и g¹, g², g³… получаются одно из другого одним умножением на g.",
      "The number r depends on k alone. So every k can be tested without the key: compute gᵏ mod p mod q and compare it with the r of the signature. The candidates go in order, and g¹, g², g³… are obtained from one another by a single multiplication by g.")),
    meter(d.k, LIMIT, tr(`найдено на шаге ${d.k} из не более чем ${LIMIT}`, `found at step ${d.k} of at most ${LIMIT}`)),
    kv({ k: d.k, [tr("умножений на g", "multiplications by g")]: d.k, [tr("кандидатов всего", "candidates in all")]: LIMIT }),

    h("h3", {}, tr("От k к закрытому ключу", "From k to the private key")),
    h("div", { class: "card", style: "display:inline-block;font-size:13px;padding:10px 14px" },
      "x = ", frac("s · k − H", "r"), " mod q"),
    bigRow(tr("H (хеш сообщения)", "H (hash of the message)"), d.digest),
    bigRow(tr("r (из условия)", "r (from the statement)"), R.toString(16)),
    bigRow(tr("s (из условия)", "s (from the statement)"), S.toString(16)),
    bigRow("k", d.k.toString(16)), bigRow("q", DSA_Q.toString(16)),
    bigRow(tr("x (закрытый ключ)", "x (the private key)"), d.x),
    h("div", { style: "margin-top:8px" }, verdict(x === toBig(d.x), tr("x пересчитан в браузере по этой формуле и совпал", "x recomputed in your browser by this formula — it matches"),
      tr("пересчёт в браузере дал другой x", "the recomputation in the browser gave a different x"))),
    h("div", {}, verdict(d.public_key_matches, tr("gˣ mod p равно открытому ключу y из условия", "gˣ mod p equals the public key y from the statement"), tr("gˣ mod p не равно y", "gˣ mod p does not equal y"))),
    h("div", {}, verdict(d.resigned_matches, tr("подпись этим x и этим k даёт те же (r, s)", "signing with this x and this k gives the same (r, s)"), tr("повторная подпись дала другие (r, s)", "signing again gave a different (r, s)"))),

    h("h3", {}, tr("Отпечаток ключа", "The key fingerprint")),
    kv({ [tr("SHA-1 от x в hex", "SHA-1 of x in hex")]: d.fingerprint }),
    verdict(d.fingerprint_ok, tr("совпал с отпечатком из условия", "matches the fingerprint in the statement"), tr("не совпал с отпечатком из условия", "does not match the fingerprint in the statement")),
  );
}
