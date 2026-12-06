// Challenge 41: unpadded RSA message recovery — a replay is refused, a blinded copy of the same ciphertext is not.
import { tr, h, hexBytes, text, kv, player, verdict } from "./common.js";
import { bigRow, toBig } from "./bignum.js";
import { invmod, modpow, evenHex } from "./set6.js";

const asText = (hex) => text(hexBytes(evenHex(hex)));
const wrap = "overflow-wrap:anywhere";

export function render(el, d) {
  const n = toBig(d.n), e = BigInt(d.e), c = toBig(d.c), s = toBig(d.s), cb = toBig(d.c_blinded), pb = toBig(d.p_blinded);
  const blindedOk = (modpow(s, e, n) * c) % n === cb;
  const inv = invmod(s, n);
  const plain = inv === null ? "" : ((pb * inv) % n).toString(16);
  const names = [tr("перехват", "capture"), tr("повтор отклонён", "replay refused"), tr("ослепление", "blinding"), tr("деление на S", "dividing by S")];
  const stages = [
    () => [
      h("p", {}, tr("Кто-то отправил серверу сообщение, зашифрованное RSA без дополнения: C = Pᵉ mod N. Атакующий перехватил C и знает открытый ключ (N, e). Сервер расшифровывает всё, что ему пришлют, но запоминает хеш каждого шифртекста и второй раз тот же шифртекст не примет.",
        "Someone sent the server a message encrypted with unpadded RSA: C = Pᵉ mod N. The attacker captured C and knows the public key (N, e). The server decrypts whatever it is sent, but it remembers the hash of every ciphertext and will not accept the same one twice.")),
      bigRow("N", d.n), bigRow("e", d.e.toString(16)), bigRow(tr("C (перехвачен)", "C (captured)"), d.c),
    ],
    () => [
      h("p", {}, tr("Самое простое — прислать серверу тот же C ещё раз. Сервер считает SHA-1 от шифртекста, находит его в списке уже виденных и отказывает.",
        "The simplest thing is to send the server the same C again. The server takes SHA-1 of the ciphertext, finds it in the list of those already seen and refuses.")),
      bigRow("C", d.c),
      h("div", { style: "margin-top:8px" }, verdict(d.replay_rejected, tr("повтор отклонён, как и задумано", "the replay is refused, as designed"),
        tr("сервер принял повтор — защиты от повтора нет", "the server accepted the replay — there is no replay protection"))),
    ],
    () => [
      h("p", {}, tr("Берём случайное число S и умножаем шифртекст на Sᵉ mod N. Получается другое число C′ с другим хешем — сервер его ещё не видел. Но расшифруется оно в P · S mod N: в RSA произведение шифртекстов — это шифртекст произведения.",
        "Take a random number S and multiply the ciphertext by Sᵉ mod N. The result is a different number C′ with a different hash — the server has not seen it. But it decrypts to P · S mod N: in RSA the product of ciphertexts is the ciphertext of the product.")),
      bigRow(tr("S (случайное)", "S (random)"), d.s), bigRow("C′ = Sᵉ · C mod N", d.c_blinded),
      h("div", { style: "margin:8px 0" }, verdict(blindedOk, tr("C′ = Sᵉ · C mod N (пересчитано в браузере)", "C′ = Sᵉ · C mod N (recomputed in your browser)"), "C′ ≠ Sᵉ · C mod N")),
      h("div", {}, verdict(d.c_blinded !== d.c, tr("C′ не равен C — сервер принял его и расшифровал", "C′ differs from C — the server accepted and decrypted it"),
        tr("C′ совпал с C", "C′ equals C"))),
      bigRow(tr("P′ (ответ сервера)", "P′ (the server's answer)"), d.p_blinded),
      h("p", { style: "margin-top:8px" }, tr("Если прочитать байты P′ как текст, смысла в них нет:", "Read as text, the bytes of P′ mean nothing:")),
      h("pre", { class: "text", style: wrap }, asText(d.p_blinded)),
    ],
    () => [
      h("p", {}, tr("Осталось убрать множитель S. «Делить» по модулю N значит умножать на обратный элемент: P = P′ · S⁻¹ mod N. Закрытый ключ не понадобился — его за нас применил сервер.",
        "What is left is to remove the factor S. “Dividing” modulo N means multiplying by the inverse: P = P′ · S⁻¹ mod N. The private key was never needed — the server applied it for us.")),
      bigRow("S⁻¹ mod N", inv === null ? "0" : inv.toString(16)), bigRow("P = P′ · S⁻¹ mod N", plain || "0"),
      h("p", { style: "margin-top:8px" }, tr("Байты P как текст:", "The bytes of P as text:")),
      h("pre", { class: "text", style: wrap }, asText(plain)),
      h("div", { style: "margin-top:8px" }, verdict(asText(plain) === d.recovered,
        tr("пересчитано в браузере и совпало с ответом решения", "recomputed in your browser and equal to the solution's answer"),
        tr("пересчёт в браузере не совпал с ответом решения", "the recomputation in the browser does not match the solution's answer"))),
    ],
  ];
  el.append(
    kv({ [tr("запросов к серверу от атакующего", "attacker's requests to the server")]: 2,
      [tr("из них принято", "of them accepted")]: 1 }),
    player({ count: stages.length, delay: 3500, label: (i) => names[i], render: (i) => stages[i]() }));
}
