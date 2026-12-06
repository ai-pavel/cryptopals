// Challenge 61: duplicate-signature key selection — one signature, two different public keys that accept it.
import { tr, h, kv, verdict } from "./common.js";
import { bigRow, toBig, bitLen } from "./bignum.js";
import { party, parties } from "./parties.js";

/** base^exp mod m by square-and-multiply, for the checks redone in the browser. */
function modpow(base, exp, m) {
  let result = 1n, b = base % m;
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
  }
  return result;
}

const check = (ok, good, bad) => h("div", { style: "margin-top:6px" }, verdict(ok, good, bad));
const hint = (s) => h("p", { class: "hint" }, s);
/** The factorisation of p − 1 as text: 2 · 11 · 43 · … */
const factorLine = (name, factors) => h("div", { class: "line", style: "font-size:12px;margin:2px 0 8px" }, `${name} − 1 = 2 · ${factors.join(" · ")}`);

export function render(el, d) {
  const e = d.ecdsa, r = d.rsa;
  const p = toBig(r.p), q = toBig(r.q), sig = toBig(r.signature), aliceN = toBig(r.alice_n), eveN = toBig(r.eve_n), eveE = toBig(r.eve_e);
  const smooth = (prime, factors) => factors.reduce((acc, f) => acc * BigInt(f), 2n) + 1n === prime;
  const padded = modpow(sig, 3n, aliceN); // what Alice's key recovers from the signature
  const disjoint = !r.p_factors.some((f) => r.q_factors.includes(f));

  el.append(
    h("p", {}, tr("Подпись подтверждает, что сообщение подписал владелец ключа, — если ключ известен заранее. Если же проверяющий принимает ключ вместе со всеми его параметрами от того, кто его предъявляет, то под готовую чужую подпись можно подобрать свой ключ.",
      "A signature proves that the owner of a key signed a message — if the key is known in advance. But if the verifier accepts a key together with all of its parameters from whoever presents it, a key of one's own can be fitted to somebody else's finished signature.")),
    kv({ [tr("сообщение", "message")]: `"${d.message}"` }),

    h("h3", {}, tr("ECDSA: Ева выбирает свою базовую точку", "ECDSA: Eve chooses her own base point")),
    h("p", {}, tr("Проверка ECDSA восстанавливает точку R = u₁·G + u₂·Q и сравнивает её координату x с r. Ева берёт случайный секрет d′ и подбирает базовую точку G′ так, чтобы (u₁ + u₂·d′)·G′ снова дало ту же R. Кривая и порядок n остаются прежними.",
      "ECDSA verification rebuilds the point R = u₁·G + u₂·Q and compares its x coordinate with r. Eve takes a random secret d′ and fits a base point G′ so that (u₁ + u₂·d′)·G′ gives the same R again. The curve and the order n stay the same.")),
    bigRow(tr("подпись: r", "signature: r"), e.r), bigRow(tr("подпись: s", "signature: s"), e.s),
    parties(
      party(tr("Ключ Алисы", "Alice's key"), [
        bigRow(tr("базовая точка G: x", "base point G: x"), "b6"),
        hint(tr("G — из условия; y не показан.", "G is the one from the statement; y is not shown.")),
        bigRow(tr("открытый ключ Q: x", "public key Q: x"), e.alice_key[0]), bigRow("Q: y", e.alice_key[1]),
        check(e.alice_verifies, tr("подпись принята", "the signature verifies"), tr("подпись не принята", "the signature does not verify")),
      ]),
      party(tr("Ключ Евы", "Eve's key"), [
        bigRow(tr("базовая точка G′: x", "base point G′: x"), e.eve_base[0]), bigRow("G′: y", e.eve_base[1]),
        bigRow(tr("открытый ключ Q′: x", "public key Q′: x"), e.eve_key[0]), bigRow("Q′: y", e.eve_key[1]),
        check(e.eve_verifies, tr("та же подпись принята", "the same signature verifies"), tr("подпись не принята", "the signature does not verify")),
        check(e.eve_base_has_order_n, tr("n · G′ = O: у новой базовой точки тот же порядок n", "n · G′ = O: the new base point has the same order n"),
          tr("у G′ другой порядок", "G′ has a different order")),
        check(e.keys_differ, tr("Q′ ≠ Q: это другой ключ", "Q′ ≠ Q: it is a different key"), tr("Q′ = Q", "Q′ = Q")),
      ])),

    h("h3", {}, tr("RSA: Ева выбирает свой модуль", "RSA: Eve chooses her own modulus")),
    h("p", {}, tr("Проверка RSA — равенство s^e = pad(m) mod N. Ева ищет e′ и N′, при которых оно выполняется для готовой подписи s: это дискретный логарифм pad(m) по основанию s. Вообще он труден, но модуль выбирает Ева. Она строит простые p и q, у которых p − 1 и q − 1 — произведения маленьких простых чисел: тогда логарифм ищется по частям, отдельно по каждому маленькому множителю.",
      "RSA verification is the equality s^e = pad(m) mod N. Eve looks for e′ and N′ that make it hold for the finished signature s: this is the discrete logarithm of pad(m) to the base s. In general it is hard, but the modulus is Eve's to choose. She builds primes p and q for which p − 1 and q − 1 are products of small primes: the logarithm is then found piece by piece, separately for every small factor.")),
    bigRow(tr("подпись s", "signature s"), r.signature),
    parties(
      party(tr("Ключ Алисы", "Alice's key"), [
        bigRow("N", r.alice_n), bigRow("e", "3"),
        check(r.alice_verifies, tr("s³ mod N = pad(m): подпись принята", "s³ mod N = pad(m): the signature verifies"), tr("подпись не принята", "the signature does not verify")),
      ]),
      party(tr("Ключ Евы", "Eve's key"), [
        bigRow("p", r.p), factorLine("p", r.p_factors),
        bigRow("q", r.q), factorLine("q", r.q_factors),
        bigRow("N′ = p · q", r.eve_n), bigRow("e′", r.eve_e),
        check(r.eve_verifies, tr("s^e′ mod N′ = pad(m): та же подпись принята", "s^e′ mod N′ = pad(m): the same signature verifies"), tr("подпись не принята", "the signature does not verify")),
        check(modpow(sig, eveE, eveN) === padded, tr("пересчитано в браузере: s^e′ mod N′ равно s³ mod N", "recomputed in your browser: s^e′ mod N′ equals s³ mod N"),
          tr("пересчёт в браузере не сошёлся", "the recomputation in the browser does not match")),
        check(smooth(p, r.p_factors) && smooth(q, r.q_factors) && p * q === eveN,
          tr("p и q действительно равны 2 · (произведение множителей) + 1, а p · q = N′ (пересчитано в браузере)", "p and q really equal 2 · (product of the factors) + 1, and p · q = N′ (recomputed in your browser)"),
          tr("множители не сходятся с p и q", "the factors do not match p and q")),
        check(disjoint, tr("у p − 1 и q − 1 нет общих множителей, кроме 2", "p − 1 and q − 1 share no factor but 2"), tr("у p − 1 и q − 1 есть общие множители", "p − 1 and q − 1 share factors")),
        check(r.eve_n_larger, tr("N′ больше N: подпись и pad(m) помещаются под новый модуль", "N′ is larger than N: the signature and pad(m) fit under the new modulus"), tr("N′ не больше N", "N′ is not larger than N")),
        check(r.eve_has_private_key, tr("у Евы есть и закрытый показатель d′: ключ полноценный", "Eve also has the private exponent d′: the key is a complete one"), tr("закрытый показатель не работает", "the private exponent does not work")),
      ])),
    kv({ [tr("множителей у p − 1 (без 2)", "factors of p − 1 (without 2)")]: r.p_factors.length,
      [tr("множителей у q − 1 (без 2)", "factors of q − 1 (without 2)")]: r.q_factors.length,
      [tr("наибольший множитель", "largest factor")]: Math.max(...r.p_factors, ...r.q_factors),
      [tr("кандидатов в простые перебрано", "prime candidates tried")]: r.candidates_tried,
      [tr("длина e′, бит", "e′ length, bits")]: bitLen(r.eve_e), [tr("длина N′, бит", "N′ length, bits")]: bitLen(r.eve_n) }),
    h("p", {}, tr("Показатель e′ получился почти той же длины, что и модуль, — обычный открытый показатель равен 3 или 65537. Это заметно, но формально допустимо.",
      "The exponent e′ came out almost as long as the modulus — an ordinary public exponent is 3 or 65537. That is conspicuous but formally allowed.")),
  );
}
