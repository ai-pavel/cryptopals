// Shared by challenges 31 and 32: recovering an HMAC byte by byte from how long the server takes to reject it.
import { tr, h, hexBytes, hex2, kv, barChart, player, verdict } from "./common.js";

const BASE_US = 1000, JITTER_US = 2000; // the simulated server's constants (timing.py)
const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));
const unknown = () => h("span", { class: "cell pad" }, h("span", { class: "x", style: "font-size:12px" }, "??"));
const ms = (us, digits = 1) => `${(us / 1000).toFixed(digits).replace(".", tr(",", "."))} ${tr("мс", "ms")}`;
const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");

function duration(s) {
  const m = Math.floor(s / 60), rest = s % 60;
  return `${m} ${tr("мин", "min")}${rest ? ` ${rest} ${tr("с", "s")}` : ""}`;
}

/** The player over the signature bytes: one chart of 256 candidates per byte. */
export function timingAttack(el, d) {
  const sig = hexBytes(d.signature), n = d.steps.length;
  const jitter = d.jitter_us ?? JITTER_US;
  el.append(
    h("h3", {}, tr("Байт за байтом", "Byte by byte")),
    kv({ [tr("файл", "file")]: d.file, [tr("задержка после каждого сравнённого байта", "delay after each compared byte")]: ms(d.delay_us),
      [tr("шум на запрос", "noise per request")]: `0–${ms(jitter, 0)}`,
      [tr("измерений на кандидата", "measurements per candidate")]: d.rounds,
      [tr("всего запросов", "requests in total")]: num(d.requests),
      [tr("столько пришлось бы ждать настоящий сервер", "waiting time against a real server")]: `≈ ${duration(d.real_time_s)}` }),
    player({
      count: n,
      delay: 1200,
      label: (i) => tr(`байт подписи ${d.steps[i].pos}`, `signature byte ${d.steps[i].pos}`),
      render: (i) => {
        const s = d.steps[i], last = i === n - 1;
        const floor = Math.min(...s.totals);
        const slowest = s.totals.indexOf(Math.max(...s.totals));
        const chart = barChart({
          title: tr(`Суммарное время ${d.rounds > 1 ? `${d.rounds} запросов` : "запроса"} для каждого из 256 значений байта — превышение над самым быстрым, мс`,
            `Total time of ${d.rounds > 1 ? `${d.rounds} requests` : "the request"} for each of the 256 byte values — excess over the fastest one, ms`),
          items: s.totals.map((t, g) => ({ value: Math.round((t - floor) / 100) / 10,
            tip: `0x${hex2(g)}\n${tr("всего", "total")} ${ms(t)}\n+${ms(t - floor)}` })),
          mark: s.byte, height: 150, xLabels: ["0x00", "0x80", "0xff"],
          markNote: tr(`выбранное значение 0x${hex2(s.byte)}; остальные столбцы — 255 других кандидатов`, `the value chosen, 0x${hex2(s.byte)}; the other bars are the 255 other candidates`),
        });
        const runnerUp = s.total_us - s.margin_us;
        return [
          chart,
          kv({ [tr("выбранный байт", "byte chosen")]: `0x${hex2(s.byte)}`,
            [tr("его суммарное время", "its total time")]: ms(s.total_us),
            [tr("лучший из остальных", "the best of the rest")]: ms(runnerUp),
            [tr("отрыв", "margin")]: `${s.margin_us >= 0 ? "+" : "−"}${ms(Math.abs(s.margin_us))}`,
            [tr("ожидаемый сигнал", "expected signal")]: last ? tr("нет", "none") : `${d.rounds > 1 ? `${d.rounds} × ${ms(d.delay_us)} = ` : ""}${ms(d.rounds * d.delay_us)}` }),
          last
            ? h("p", {}, tr(`Последний байт время не выдаёт: при любом его значении сервер сравнивает все ${n} байт и тратит одинаковое время, так что на графике один шум (самым медленным оказалось 0x${hex2(slowest)}). Решает код ответа HTTP: только на 0x${hex2(s.byte)} сервер ответил 200.`,
              `Timing says nothing about the last byte: whatever its value, the server compares all ${n} bytes and spends the same time, so the chart is pure noise (the slowest happened to be 0x${hex2(slowest)}). The HTTP status decides: only for 0x${hex2(s.byte)} did the server answer 200.`))
            : h("p", {}, tr(`С верным байтом на позиции ${s.pos} сервер успевает сравнить на один байт больше и «спит» на одну задержку дольше, прежде чем отказать. Берём самое медленное значение.`,
              `With the right byte at position ${s.pos} the server compares one more byte and “sleeps” one delay longer before it refuses. We take the slowest value.`)),
          h("div", { class: "rows" },
            h("div", { class: "lab" }, tr("подпись к этому шагу", "signature so far")),
            h("div", { class: "cells" }, sig.map((b, j) => (j < i ? hexCell(b, "k3") : j === i ? hexCell(b, "k2 new") : unknown())))),
          h("div", { class: "legend" },
            h("span", {}, h("i", { style: "background:var(--series-3)" }), tr("байты, найденные раньше", "bytes found earlier")),
            h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("байт этого шага", "this step's byte")),
            h("span", {}, "?? — ", tr("ещё не известно", "not known yet"))),
        ];
      },
    }),
    h("h3", {}, tr("Результат", "Result")),
    kv({ [tr("найденная подпись", "signature found")]: d.signature }),
    verdict(d.accepted, tr("сервер ответил 200: подпись верна", "the server answered 200: the signature is valid"), tr("сервер ответил 500: подпись неверна", "the server answered 500: the signature is wrong")),
  );
}

/** The paragraph both challenges open with: what is simulated and what it would cost for real. */
export function simulationNote(d) {
  const jitter = d.jitter_us ?? JITTER_US;
  return h("p", {}, tr(`Время здесь не настоящее. Вместо веб-сервера и настоящего sleep — модель: на каждый запрос она сообщает, сколько он «длился» по виртуальным часам: ${ms(BASE_US, 0)} постоянных расходов, случайный шум 0–${ms(jitter, 0)} и ${ms(d.delay_us)} за каждый сравнённый байт. Запуск занимает доли секунды; настоящему серверу с настоящими задержками на те же ${num(d.requests)} запросов понадобилось бы около ${duration(d.real_time_s)}.`,
    `Time is not real here. Instead of a web server and a real sleep there is a model: for every request it reports how long the request “took” on a virtual clock: ${ms(BASE_US, 0)} of fixed cost, random noise of 0–${ms(jitter, 0)}, and ${ms(d.delay_us)} for every byte compared. The run takes a fraction of a second; a real server with real delays would need about ${duration(d.real_time_s)} for the same ${num(d.requests)} requests.`));
}
