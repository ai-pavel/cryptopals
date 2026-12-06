// Challenge 32: the same leak with a 0.5 ms delay hidden under 0–2 ms of noise — repeated measurements are summed.
import { tr, h, verdict } from "./common.js";
import { timingAttack, simulationNote } from "./timing_attack.js";

export function render(el, d) {
  const n = d.steps.length, nv = d.naive;
  const us = (v) => `${String(v / 1000).replace(".", tr(",", "."))} ${tr("мс", "ms")}`;
  const card = (title, ...kids) => h("li", { class: "card", style: "font-family:var(--sans);font-size:13px;padding:10px 12px" },
    h("div", { style: "font-weight:600;margin-bottom:4px" }, title), ...kids);
  el.append(
    h("p", {}, tr(`Та же утечка, что в челлендже 31, но задержка на байт теперь ${us(d.delay_us)}, а случайный шум — от 0 до ${us(d.jitter_us)}. Одно измерение больше ничего не говорит: шум больше сигнала. Но шум случаен, а сигнал постоянен, поэтому каждое значение байта измеряется ${d.rounds} раз и сравниваются суммы: сигнал складывается в ${d.rounds} × ${us(d.delay_us)} = ${us(d.rounds * d.delay_us)}, а шум частично гасит сам себя.`,
      `The same leak as in challenge 31, but the delay per byte is now ${us(d.delay_us)} while the random noise is anywhere from 0 to ${us(d.jitter_us)}. A single measurement no longer tells anything: the noise is larger than the signal. But the noise is random and the signal is constant, so every byte value is measured ${d.rounds} times and the sums are compared: the signal adds up to ${d.rounds} × ${us(d.delay_us)} = ${us(d.rounds * d.delay_us)}, while the noise partly cancels itself.`)),
    simulationNote(d),
    h("h3", {}, tr("Одно измерение против многих", "One measurement against many")),
    h("ul", { class: "cases" },
      card(tr(`Как в челлендже 31: ${nv.rounds} измерение на кандидата`, `As in challenge 31: ${nv.rounds} measurement per candidate`),
        h("div", {}, tr(`Верных байтов подряд с начала подписи: ${nv.correct_bytes} из ${n}. После первой ошибки все следующие байты подбираются уже впустую.`,
          `Correct bytes in a row from the start of the signature: ${nv.correct_bytes} of ${n}. After the first mistake every later byte is searched for in vain.`)),
        h("div", { style: "margin-top:4px" }, verdict(nv.accepted, tr("сервер принял подпись", "the server accepted the signature"), tr("сервер отклонил подпись — атака не удалась", "the server rejected the signature — the attack fails")))),
      card(tr(`${d.rounds} измерений на кандидата, сравниваются суммы`, `${d.rounds} measurements per candidate, the sums are compared`),
        d.accepted ? h("div", {}, tr(`Верных байтов: ${n} из ${n}.`, `Correct bytes: ${n} of ${n}.`)) : null,
        h("div", { style: "margin-top:4px" }, verdict(d.accepted, tr("сервер принял подпись — атака удалась", "the server accepted the signature — the attack succeeds"), tr("сервер отклонил подпись", "the server rejected the signature"))))),
  );
  timingAttack(el, d);
}
