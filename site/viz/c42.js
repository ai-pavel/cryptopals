// Challenge 42: Bleichenbacher's e = 3 signature forgery — the block a forged signature cubes to, next to a correct one.
import { tr, h, hexBytes, kv, verdict } from "./common.js";
import { bigRow, toBig, bitLen } from "./bignum.js";
import { hexCell } from "./set6.js";

const ASN1_LEN = 15, HASH_LEN = 20;

/** Splits a signature block into its parts: 00 01, the run of FF, the 00 separator, ASN.1, hash, the rest. */
function parts(bytes) {
  let i = 2;
  while (i < bytes.length && bytes[i] === 0xff) i++;
  const a = i + 1, hsh = a + ASN1_LEN, end = hsh + HASH_LEN;
  return [bytes.slice(0, 2), bytes.slice(2, i), bytes.slice(i, a), bytes.slice(a, hsh), bytes.slice(hsh, end), bytes.slice(end)];
}

export function render(el, d) {
  const cubed = hexBytes(d.cubed), size = cubed.length;
  const prefix = hexBytes(d.prefix);
  const asn1 = prefix.slice(4, 4 + ASN1_LEN), digest = hexBytes(d.digest);
  const correct = [0, 1, ...new Array(size - 3 - ASN1_LEN - HASH_LEN).fill(0xff), 0, ...asn1, ...digest];
  const forged = toBig(d.forged);
  const cubeOk = forged * forged * forged === toBig(d.cubed);

  const labels = [
    ["00 01", tr("начало блока подписи", "start of a signature block")],
    ["FF…", tr("заполнитель", "filler")],
    ["00", tr("разделитель", "separator")],
    ["ASN.1", tr("метка «дальше идёт SHA-1»", "the tag “a SHA-1 hash follows”")],
    ["SHA-1", tr(`хеш сообщения «${d.message}»`, `hash of the message “${d.message}”`)],
    [tr("мусор", "garbage"), tr("что угодно: сюда попадает остаток куба", "anything: the rest of the cube lands here")],
  ];
  const block = (bytes) => {
    const p = parts(bytes);
    return h("div", { class: "rows", style: "align-items:start" }, p.flatMap((seg, k) => [
        h("div", { class: "lab" }, labels[k][0], h("br"), h("span", { class: "len" }, `× ${seg.length}`)),
        h("div", { class: "cells" }, seg.length ? seg.map((b) => hexCell(b, `k${k + 1}`))
          : h("span", { class: "len", style: "align-self:center" }, tr("— ничего: хеш стоит в самом конце блока", "— nothing: the hash sits at the very end of the block"))),
      ]));
  };

  el.append(
    h("p", {}, tr("Подпись RSA — это число, которое после возведения в степень e (здесь в куб) по модулю n даёт блок строго заданного вида, с хешем сообщения в конце. Получить такое число может только владелец закрытого ключа. Но если проверяющий смотрит лишь на начало блока и не проверяет, что хеш стоит в самом конце, блок можно подобрать без ключа: поставить хеш ближе к началу, а хвост заполнить чем придётся.",
      "An RSA signature is a number that, raised to the power e (here: cubed) modulo n, gives a block of a strictly fixed shape with the message hash at the end. Only the owner of the private key can produce such a number. But if the verifier looks only at the start of the block and does not check that the hash sits at the very end, a block can be made without the key: put the hash near the front and let the tail be whatever it turns out to be.")),
    kv({ [tr("сообщение", "message")]: `"${d.message}"`, "SHA-1": d.digest, [tr("размер блока, байт", "block size, bytes")]: size }),

    h("h3", {}, tr("Как выглядит правильный блок", "What a correct block looks like")),
    block(correct),

    h("h3", {}, tr("Блок, в который превращается подделка", "The block the forgery turns into")),
    h("p", {}, tr(`Берём нужное начало (${prefix.length} байт), дописываем ${d.garbage_len} нулевых байтов, извлекаем из этого числа обычный кубический корень и берём следующее целое. Его куб чуть больше исходного числа: начало осталось тем же, а нули превратились в мусор.`,
      `Take the required start (${prefix.length} bytes), append ${d.garbage_len} zero bytes, take the ordinary cube root of that number and move to the next integer. Its cube is slightly larger than the number we started from: the start is unchanged, and the zeros have turned into garbage.`)),
    bigRow(tr("поддельная подпись", "forged signature"), d.forged),
    block(cubed),
    h("div", { style: "margin-top:10px" }, verdict(cubeOk, tr("подпись в кубе равна этому блоку (пересчитано в браузере)", "the signature cubed equals this block (recomputed in your browser)"),
      tr("куб подписи не равен блоку", "the cube of the signature does not equal the block"))),
    h("div", {}, verdict(!d.wraps_modulus, tr(`куб меньше модуля: подпись занимает ${bitLen(d.forged)} бит, её куб — ${bitLen(d.cubed)}, так что «mod n» ничего не меняет и ключ не участвует`,
      `the cube is smaller than the modulus: the signature takes ${bitLen(d.forged)} bits, its cube ${bitLen(d.cubed)}, so “mod n” changes nothing and the key plays no part`),
      tr("куб больше модуля — приём не сработал бы", "the cube exceeds the modulus — the trick would not work"))),
    h("div", { class: "legend" }, labels.map(([name, what], k) =>
      h("span", {}, h("i", { style: `background:var(--series-${k + 1})` }), `${name} — ${what}`))),

    h("h3", {}, tr("Три проверки", "Three checks")),
    h("ul", { class: "cases" },
      [[tr("Небрежный проверяющий, поддельная подпись", "Sloppy verifier, forged signature"),
        tr("Читает 00 01, пропускает FF, видит 00, ASN.1 и хеш — и на этом останавливается.", "Reads 00 01, skips the FF bytes, sees 00, ASN.1 and the hash — and stops there."),
        verdict(!d.sloppy_accepts_forged, tr("отклонил", "rejected"), tr("принял подделку — атака удалась", "accepted the forgery — the attack worked"))],
      [tr("Строгий проверяющий, поддельная подпись", "Strict verifier, forged signature"),
        tr("Сам строит правильный блок целиком и сравнивает все байты.", "Builds the whole correct block itself and compares every byte."),
        verdict(!d.strict_accepts_forged, tr("отклонил подделку, как и должен", "rejected the forgery, as it should"), tr("принял подделку", "accepted the forgery"))],
      [tr("Строгий проверяющий, настоящая подпись", "Strict verifier, genuine signature"),
        tr("Подпись сделана закрытым ключом; её куб по модулю n — правильный блок.", "The signature is made with the private key; its cube modulo n is the correct block."),
        verdict(d.strict_accepts_real, tr("принял", "accepted"), tr("отклонил настоящую подпись — так быть не должно", "rejected a genuine signature — this should not happen"))],
      ].map(([title, what, v], i) => h("li", { class: "card", style: "font-family:var(--sans);font-size:13px;padding:10px 12px" },
        h("div", { style: "font-weight:600;margin-bottom:4px" }, `${i + 1}. ${title}`), h("div", { style: "margin-bottom:6px" }, what), v))),
  );
}
