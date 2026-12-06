// Challenge 13: ECB cut-and-paste — ciphertext blocks from two oracle calls are recombined.
import { tr, h, hexBytes, chr, kv, player, blockChips, verdict } from "./common.js";

const blockText = (hex) => hexBytes(hex).map(chr).join("");

export function render(el, d) {
  const [a, b] = d.steps;
  const call = (s, series, what) => [
    h("p", {}, what),
    kv({ email: blockText(s.email_hex) }),
    h("h3", {}, tr("Внутри оракула: открытый текст по блокам", "Inside the oracle: plaintext by block")),
    blockChips(s.plain, { text: blockText, color: (_, i) => (s.take.includes(i) ? series : 0) }),
    h("h3", {}, tr("Что получает атакующий", "What the attacker receives")),
    blockChips(s.cipher, { color: (_, i) => (s.take.includes(i) ? series : 0),
      note: (_, i) => (s.take.includes(i) ? `  ← ${tr("берём", "take")}` : "") }),
  ];
  const stages = [
    () => call(a, 1, tr("Подбираем длину email так, чтобы блок 1 закончился ровно на «role=». Тогда слово «user» уходит в отдельный, последний блок.",
      "We pick an email length that makes block 1 end exactly at “role=”. The word “user” then falls into a separate, last block.")),
    () => call(b, 2, tr("Второй email построен так, чтобы блок 1 целиком состоял из «admin» и корректного дополнения PKCS#7.",
      "The second email is built so that block 1 consists entirely of “admin” plus valid PKCS#7 padding.")),
    () => [
      h("p", {}, tr("Склеиваем: два блока из первого ответа и один из второго. Ключ для этого не нужен — блоки ECB независимы.",
        "Paste them together: two blocks from the first response and one from the second. No key is needed — ECB blocks are independent.")),
      blockChips(d.forged, { color: (_, i) => (i < 2 ? 1 : 2), note: (_, i) => `  ← ${i < 2 ? "A" : "B"}${i < 2 ? i : 1}` }),
    ],
    () => [
      h("p", {}, tr("Сервер расшифровывает поддельный шифртекст и разбирает его как обычный профиль.", "The server decrypts the forged ciphertext and parses it as an ordinary profile.")),
      h("pre", { class: "text" }, d.decrypted),
      kv(d.profile),
      verdict(d.profile.role === "admin", "role = admin", "role ≠ admin"),
    ],
  ];
  const names = [tr("запрос A", "query A"), tr("запрос B", "query B"), tr("склейка", "paste"), tr("результат", "result")];
  el.append(player({ count: stages.length, delay: 2500, label: (i) => names[i], render: (i) => stages[i]() }));
}
