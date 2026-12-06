// Challenge 47: Bleichenbacher's PKCS#1 v1.5 padding oracle on a 256-bit modulus — steps 2a, 2c and 3.
import { tr, h } from "./common.js";
import { bleichenbacher } from "./bb98.js";

export function render(el, d) {
  bleichenbacher(el, d, [
    h("p", {}, tr("Сервер расшифровывает присланное число и сообщает лишь одно: начинается ли результат с байтов 00 02, как положено блоку с дополнением PKCS#1 v1.5. «Да» означает, что число лежит между 2B и 3B − 1, где B — единица с нулями на месте всех байтов, кроме первых двух. Атакующий умножает шифртекст на sᵉ — открытый текст m умножается на s — и ищет такие s, при которых ответ «да». Каждое «да» — это неравенство 2B ≤ m · s − r · n < 3B, из которого получаются более узкие границы для m.",
      "The server decrypts the number it is sent and reports one thing only: whether the result starts with the bytes 00 02, as a PKCS#1 v1.5 padded block should. “Yes” means the number lies between 2B and 3B − 1, where B is a one followed by zeros in place of every byte except the first two. The attacker multiplies the ciphertext by sᵉ — the plaintext m is multiplied by s — and looks for values of s that get a “yes”. Every “yes” is an inequality 2B ≤ m · s − r · n < 3B, which yields tighter bounds on m.")),
    h("p", {}, tr("Модуль здесь всего 256 бит — так просит условие. В этом прогоне после первого же множителя остаётся один интервал, и дальше работает только быстрый шаг 2c.",
      "The modulus here is only 256 bits, as the statement asks. In this run a single interval is left after the very first multiplier, and from then on only the fast step 2c is at work.")),
  ]);
}
