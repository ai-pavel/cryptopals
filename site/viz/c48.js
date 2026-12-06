// Challenge 48: the complete Bleichenbacher attack on a 767-bit modulus; this run still never needs step 2b.
import { tr, h } from "./common.js";
import { bleichenbacher } from "./bb98.js";

export function render(el, d) {
  bleichenbacher(el, d, [
    h("p", {}, tr("Та же атака, что в челлендже 47, но модуль втрое длиннее. Оракул по-прежнему отвечает только «начинается с 00 02» или «нет», а атакующий умножает шифртекст на sᵉ и по каждому «да» сужает границы открытого текста.",
      "The same attack as in challenge 47, with a modulus three times as long. The oracle still answers only “starts with 00 02” or “no”, and the attacker multiplies the ciphertext by sᵉ and tightens the bounds on the plaintext with every “yes”.")),
    h("p", {}, tr(`На большом модуле после первого множителя часто остаётся несколько интервалов; для этого в коде есть шаг 2b и объединение интервалов в шаге 3. В этом прогоне они не понадобились: интервалов ни разу не было больше ${d.max_intervals}, поэтому все раунды после первого — шаг 2c. Начальное значение генератора подобрано так, чтобы запросов было мало.`,
      `On a large modulus several intervals often survive the first multiplier; the code has step 2b and the merging of intervals in step 3 for that. This run did not need them: the number of intervals never exceeded ${d.max_intervals}, so every round after the first is step 2c. The generator seed was chosen so that few queries are needed.`)),
  ]);
}
