// Challenge 52: multicollisions — n collisions in a row give 2^n colliding messages, enough to collide a second hash too.
import { tr, h, cell, kv, player, verdict } from "./common.js";

const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
const hex = (v, digits) => v.toString(16).padStart(digits, "0");
const sup = (n) => String(n).replace(/\d/g, (c) => "⁰¹²³⁴⁵⁶⁷⁸⁹"[c]);

export function render(el, d) {
  const n = d.steps.length, fd = Math.ceil(d.f_bits / 4), gd = Math.ceil(d.g_bits / 4);
  // Which block of each pair a message uses: its k-th 16-byte block read as a number.
  const picks = (msg) => msg.match(/.{32}/g).map((b, k) => (parseInt(b.slice(-8), 16) === d.steps[k].a ? "A" : "B"));
  const pa = picks(d.message_a), pb = picks(d.message_b);
  const table = (upto, cur) => h("div", { class: "xscroll" }, h("table", { class: "tbl" },
    h("tr", {}, ["№", tr("состояние до", "state before"), tr("блок A", "block A"), tr("блок B", "block B"),
      tr("состояние после", "state after"), tr("попыток", "tries"), tr("сообщений в пуле", "messages in the pool")].map((c) => h("th", {}, c))),
    d.steps.slice(0, upto).map((s, k) => h("tr", { class: k === cur ? "cur" : "" },
      [s.n, hex(s.state, fd), `#${s.a}`, `#${s.b}`, hex(s.next, fd), s.tries, `2${sup(s.n)} = ${num(2 ** s.n)}`].map((c) => h("td", {}, String(c)))))));
  const picksRow = (label, mine, other) => [h("div", { class: "lab" }, label),
    h("div", { class: "cells" }, mine.map((p, k) => h("span", { class: `cell ${p !== other[k] ? "k2 new" : ""}` },
      h("span", { class: "c" }, p), h("span", { class: "x" }, `#${d.steps[k][p === "A" ? "a" : "b"]}`))))];
  const differing = pa.filter((p, k) => p !== pb[k]).length;
  const total = d.f_calls + d.g_calls;

  el.append(
    h("p", {}, tr(`Обе хеш-функции здесь игрушечные и построены из AES: у дешёвой f состояние ${d.f_bits} бит, у более стойкой g — ${d.g_bits} бит. Этого хватает, чтобы каждая коллизия находилась за несколько сотен попыток. Блок сообщения — просто номер, записанный в 16 байт; ниже он показан как #номер.`,
      `Both hash functions here are toys built from AES: the cheap one, f, has a ${d.f_bits}-bit state and the stronger one, g, has ${d.g_bits} bits. That is small enough for each collision to take a few hundred tries. A message block is just a number written into 16 bytes; below it is shown as #number.`)),
    h("p", {}, tr("Хеш обрабатывает сообщение блок за блоком и помнит только состояние. Если два разных блока переводят состояние в одно и то же новое, дальше неважно, какой из них стоял. Найдя такую пару на каждой из n позиций подряд, получаем 2ⁿ сообщений с одним хешем f.",
      "A hash processes a message block by block and remembers nothing but its state. If two different blocks take the state to the same new state, it no longer matters which of them was there. Finding such a pair at each of n positions in a row gives 2ⁿ messages with the same f hash.")),
    player({
      count: n + 1, delay: 1500, start: 0,
      label: (i) => (i < n ? tr(`коллизия ${i + 1} в f`, `collision ${i + 1} in f`) : tr("коллизия в g", "the collision in g")),
      render: (i) => {
        if (i < n) {
          const s = d.steps[i];
          return [
            h("p", {}, tr(`Из состояния ${hex(s.state, fd)} блоки #${s.a} и #${s.b} ведут в одно и то же состояние ${hex(s.next, fd)}. Пара нашлась за ${s.tries} попыток. Пул сообщений с одинаковым хешем f удвоился: теперь их ${num(2 ** s.n)}.`,
              `From state ${hex(s.state, fd)}, blocks #${s.a} and #${s.b} lead to the same state ${hex(s.next, fd)}. The pair took ${s.tries} tries to find. The pool of messages with the same f hash has doubled: there are now ${num(2 ** s.n)}.`)),
            table(i + 1, i),
            s.n >= d.g_bits / 2 && i < n - 1 ? h("p", { class: "gap" }, tr(`В пуле уже 2${sup(s.n)} сообщений — столько нужно, чтобы совпадение в g стало вероятным. Все они захешированы функцией g, но совпадения пока нет: добавляем ещё одну пару.`,
              `The pool already holds 2${sup(s.n)} messages — as many as it takes for a match in g to become likely. All of them have been hashed with g, but no two agree yet: one more pair is added.`)) : null,
          ];
        }
        return [
          h("p", {}, tr(`Все ${num(d.pool)} сообщений пула имеют один хеш f. Каждое из них хешируется функцией g, и среди результатов находятся два одинаковых: сообщения № ${d.pick_a} и № ${d.pick_b}. Они отличаются выбором блока в ${differing} позициях из ${n}.`,
            `All ${num(d.pool)} messages in the pool share one f hash. Each of them is hashed with g, and two of the results are equal: messages no. ${d.pick_a} and no. ${d.pick_b}. They differ in the choice of block at ${differing} of the ${n} positions.`)),
          h("div", { class: "rows" },
            ...picksRow(tr(`сообщение № ${d.pick_a}`, `message no. ${d.pick_a}`), pa, pb),
            ...picksRow(tr(`сообщение № ${d.pick_b}`, `message no. ${d.pick_b}`), pb, pa)),
          h("div", { class: "legend" },
            h("span", {}, tr("A / B — какой блок пары взят; под буквой его номер", "A / B — which block of the pair is used; its number is below the letter")),
            h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("позиции, где сообщения различаются (в рамке)", "positions where the messages differ (outlined)"))),
          kv({ [tr("хеш f обоих сообщений", "f hash of both messages")]: hex(d.f_hash, fd), [tr("хеш g обоих сообщений", "g hash of both messages")]: hex(d.g_hash, gd),
            [tr("f ‖ g", "f ‖ g")]: hex(d.f_hash, fd) + hex(d.g_hash, gd) }),
          verdict(d.differ, tr("сообщения разные, а оба хеша совпали", "the messages differ, yet both hashes agree"), tr("сообщения одинаковы", "the messages are identical")),
        ];
      },
    }),
    h("h3", {}, tr("Сколько это стоило", "What it cost")),
    kv({ [tr("вызовов функции сжатия f", "calls of f's compression function")]: num(d.f_calls),
      [tr("вызовов функции сжатия g", "calls of g's compression function")]: num(d.g_calls),
      [tr("всего", "total")]: num(total),
      [tr(`ожидалось для хеша в ${d.f_bits + d.g_bits} бит`, `expected for a ${d.f_bits + d.g_bits}-bit hash`)]: `2${sup((d.f_bits + d.g_bits) / 2)} = ${num(d.naive_cost)}`,
      [tr("выигрыш", "saving")]: tr(`в ${Math.round(d.naive_cost / total)} раз`, `${Math.round(d.naive_cost / total)}×`) }),
    h("p", {}, tr(`Склейка f ‖ g выглядит как хеш в ${d.f_bits + d.g_bits} бит, и коллизия в нём должна стоить около 2${sup((d.f_bits + d.g_bits) / 2)} вызовов. На деле хватило ${num(total)}: ${n} дешёвых коллизий в f и хеширование пула функцией g. Стойкости двух хешей не перемножились, а почти что сложились.`,
      `The concatenation f ‖ g looks like a ${d.f_bits + d.g_bits}-bit hash, in which a collision should cost about 2${sup((d.f_bits + d.g_bits) / 2)} calls. In practice ${num(total)} were enough: ${n} cheap collisions in f plus hashing the pool with g. The strengths of the two hashes did not multiply; they very nearly just added up.`)),
  );
}
