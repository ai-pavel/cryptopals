// Challenge 49: CBC-MAC forgery — a sender-chosen IV, then length extension under a fixed IV.
import { tr, h, hexBytes, strBytes, cell, chr, hex2, kv, player, verdict } from "./common.js";

const hexCell = (b, cls = "") => h("span", { class: `cell ${cls}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)));
const row = (label, cells) => [h("div", { class: "lab" }, label), h("div", { class: "cells" }, cells)];
const num = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
const xor = (a, b) => a.map((x, i) => x ^ b[i]);
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** Part 1: the request carries its own IV, so the first block can be rewritten for free. */
function controlledIv(p) {
  const b0 = strBytes(p.signed).slice(0, 16), f0 = strBytes(p.forged).slice(0, 16);
  const iv = hexBytes(p.iv), fiv = hexBytes(p.forged_iv);
  const diff = xor(b0, f0), changed = diff.map((x) => x !== 0);
  const count = changed.filter(Boolean).length;
  const mark = (i) => (changed[i] ? "k2 new" : "");
  const names = [tr("подписанное сообщение", "the signed message"), tr("меняем блок и IV", "change the block and the IV"),
    tr("проверка на сервере", "the server's check")];
  return player({
    count: 3, delay: 3500, label: (i) => names[i],
    render: (i) => {
      if (i === 0) return [
        h("p", {}, tr("Атакующий переводит деньги самому себе — такой запрос клиент подпишет без возражений. IV выбирает клиент и отправляет рядом с сообщением. Первым шагом CBC складывает блок 0 с IV по XOR, и только результат попадает в AES.",
          "The attacker transfers money to itself — a request the client signs without objection. The client picks the IV and sends it next to the message. The first thing CBC does is XOR block 0 with the IV, and only the result goes into AES.")),
        kv({ [tr("сообщение", "message")]: p.signed, "MAC": p.mac }),
        h("div", { class: "rows" },
          row(tr("блок 0", "block 0"), b0.map((b) => cell(b))),
          row("IV", iv.map((b) => hexCell(b))),
          row(tr("блок 0 ⊕ IV → в AES", "block 0 ⊕ IV → into AES"), xor(b0, iv).map((b) => hexCell(b, "k3")))),
      ];
      if (i === 1) return [
        h("p", {}, tr(`Меняем отправителя: ${count} байт блока 0 становятся другими. В тех же позициях меняем IV на ту же разницу. Обе правки стоят под одним XOR и гасят друг друга.`,
          `Change the sender: ${count} bytes of block 0 become different. Change the IV by the same difference at the same positions. Both edits sit under one XOR and cancel each other.`)),
        h("div", { class: "rows" },
          row(tr("блок 0, подписанный", "block 0, signed"), b0.map((b, j) => cell(b, changed[j] ? "k1" : ""))),
          row(tr("блок 0, поддельный", "block 0, forged"), f0.map((b, j) => cell(b, mark(j)))),
          row(tr("разница (⊕)", "difference (⊕)"), diff.map((b, j) => hexCell(b, changed[j] ? "k2" : ""))),
          row(tr("IV, исходный", "IV, original"), iv.map((b, j) => hexCell(b, changed[j] ? "k1" : ""))),
          row(tr("IV ⊕ разница", "IV ⊕ difference"), fiv.map((b, j) => hexCell(b, mark(j))))),
        h("div", { class: "legend" },
          h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("байты, которые будут изменены", "bytes about to change")),
          h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("изменённые байты (в рамке)", "changed bytes (outlined)"))),
      ];
      const fed = xor(f0, fiv);
      return [
        h("p", {}, tr("Сервер складывает присланный блок 0 с присланным IV. Получается ровно то же, что и в шаге 1, поэтому дальше вся цепочка CBC идёт как раньше и MAC совпадает.",
          "The server XORs the block 0 it received with the IV it received. The result is exactly what it was in step 1, so the rest of the CBC chain runs as before and the MAC is the same.")),
        h("div", { class: "rows" },
          row(tr("блок 0, поддельный", "block 0, forged"), f0.map((b, j) => cell(b, mark(j)))),
          row(tr("IV, поддельный", "IV, forged"), fiv.map((b, j) => hexCell(b, mark(j)))),
          row(tr("блок 0 ⊕ IV → в AES", "block 0 ⊕ IV → into AES"), fed.map((b) => hexCell(b, "k3")))),
        h("div", { class: "gap" }, verdict(same(fed, xor(b0, iv)), tr("вход AES тот же, что у подписанного сообщения", "the AES input is the same as for the signed message"),
          tr("вход AES изменился", "the AES input changed"))),
        kv({ [tr("поддельное сообщение", "forged message")]: p.forged, "IV": p.forged_iv, "MAC": p.mac }),
        verdict(p.accepted, tr("сервер принял подделку: перевод со счёта alice", "the server accepted the forgery: a transfer out of alice's account"),
          tr("сервер отклонил подделку", "the server rejected the forgery")),
      ];
    },
  });
}

/** Part 2: IV fixed at zero, but a MAC is a valid starting point for a second message. */
function extension(p) {
  const blocks = p.forged_blocks;
  const captured = strBytes(p.captured), extra = strBytes(p.extra);
  const glueAt = Math.floor(captured.length / 16) + 1; // the victim's message with padding fills this many blocks
  const first = extra.slice(0, 16), mac = hexBytes(p.captured_mac);
  const glue = hexBytes(blocks[glueAt]);
  const blockText = (hex) => hexBytes(hex).map(chr).join("");
  const part = (i) => (i < glueAt ? 1 : i === glueAt ? 2 : 3);
  const labels = ["", tr("сообщение жертвы + дополнение", "the victim's message + padding"),
    tr("склейка: блок 0 атакующего ⊕ MAC жертвы", "glue: the attacker's block 0 ⊕ the victim's MAC"),
    tr("хвост сообщения атакующего", "the tail of the attacker's message")];
  const chips = () => [
    h("div", { class: "chips" }, blocks.map((b, i) => h("span", { class: "chip", style: `border-left-color:var(--series-${part(i)})` },
      `${i}  ${blockText(b)}  ← ${[, tr("жертва", "victim"), tr("склейка", "glue"), tr("атакующий", "attacker")][part(i)]}`))),
    h("div", { class: "legend" }, [1, 2, 3].map((s) => h("span", {}, h("i", { style: `background:var(--series-${s})` }), labels[s]))),
  ];
  // What the server sees after "tx_list=": entries separated by ";", each must be name:digits.
  const all = blocks.flatMap((b) => hexBytes(b));
  const str = all.map((b) => String.fromCharCode(b)).join("");
  const entries = str.slice(str.indexOf("tx_list=") + 8).split(";").map((e) => {
    const [to, ...rest] = e.split(":");
    return { shown: strBytes(e).map(chr).join(""), ok: /^[A-Za-z0-9]+$/.test(to) && /^[0-9]+$/.test(rest.join(":")) };
  });
  const gain = p.transfers.filter((t) => t.from === "alice" && t.to === "mally").reduce((s, t) => s + t.amount, 0);
  const names = [tr("перехваченное сообщение", "the captured message"), tr("сообщение атакующего", "the attacker's message"),
    tr("склейка", "the splice"), tr("что исполнил сервер", "what the server carried out")];
  return player({
    count: 4, delay: 3500, label: (i) => names[i],
    render: (i) => {
      if (i === 0) return [
        h("p", {}, tr("IV теперь всегда нулевой, а в сообщении — список переводов. Атакующий перехватывает настоящий запрос жертвы вместе с его MAC. MAC — это состояние цепочки CBC после последнего блока.",
          "The IV is now always zero and the message holds a list of transfers. The attacker captures a genuine request of the victim together with its MAC. The MAC is the state of the CBC chain after the last block.")),
        kv({ [tr("сообщение жертвы", "the victim's message")]: p.captured, "MAC": p.captured_mac }),
      ];
      if (i === 1) return [
        h("p", {}, tr("Второе сообщение атакующий подписывает честно: оно переводит его же деньги ему самому, и клиент не возражает.",
          "The attacker gets a second message signed honestly: it moves the attacker's own money to the attacker, and the client does not object.")),
        kv({ [tr("сообщение атакующего", "the attacker's message")]: p.extra, "MAC": p.extra_mac }),
      ];
      if (i === 2) return [
        h("p", {}, tr("Дописываем второе сообщение к первому. Чтобы цепочка продолжилась так, будто второе сообщение началось с нулевого IV, его первый блок складываем по XOR с MAC жертвы: при проверке этот MAC сократится сам с собой.",
          "Append the second message to the first. For the chain to go on as if the second message had started from a zero IV, its first block is XORed with the victim's MAC: during verification that MAC cancels itself out.")),
        h("div", { class: "rows" },
          row(tr("блок 0 атакующего", "the attacker's block 0"), first.map((b) => cell(b))),
          row(tr("MAC жертвы", "the victim's MAC"), mac.map((b) => hexCell(b))),
          row(tr("их XOR = склейка", "their XOR = the glue block"), glue.map((b) => hexCell(b, "k2")))),
        h("h3", {}, tr("Поддельное сообщение по блокам", "The forged message by block")),
        ...chips(),
        h("p", { class: "gap" }, tr("Непечатаемые байты показаны точками. Блок склейки выглядит как мусор — им он и является.",
          "Unprintable bytes are shown as dots. The glue block looks like garbage — and it is.")),
      ];
      return [
        h("p", {}, tr("MAC поддельного сообщения равен MAC второго сообщения атакующего — его даже не пришлось вычислять. Сервер проверяет MAC, затем разбирает список переводов и пропускает записи, которые не похожи на «получатель:сумма».",
          "The MAC of the forged message equals the MAC of the attacker's second message — it did not even have to be computed. The server checks the MAC, then parses the transfer list and skips entries that do not look like “recipient:amount”.")),
        kv({ [tr("MAC подделки", "MAC of the forgery")]: p.forged_mac, [tr("MAC сообщения атакующего", "MAC of the attacker's message")]: p.extra_mac }),
        verdict(p.accepted && p.forged_mac === p.extra_mac, tr("MAC верен, сервер принял сообщение", "the MAC is valid, the server accepted the message"),
          tr("сервер отклонил сообщение", "the server rejected the message")),
        h("h3", {}, tr("Записи списка, как их видит сервер", "The list entries as the server sees them")),
        h("div", { class: "xscroll" }, h("table", { class: "tbl" },
          h("tr", {}, h("th", {}, tr("запись", "entry")), h("th", {}, tr("решение сервера", "the server's decision"))),
          entries.map((e) => h("tr", {}, h("td", { class: "wrap" }, e.shown),
            h("td", { class: "sans" }, verdict(e.ok, tr("перевод исполнен", "transfer carried out"), tr("пропущена: не «получатель:сумма»", "skipped: not “recipient:amount”"))))))),
        h("h3", {}, tr("Исполненные переводы", "Transfers carried out")),
        h("div", { class: "xscroll" }, h("table", { class: "tbl" },
          h("tr", {}, h("th", {}, tr("со счёта", "from")), h("th", {}, tr("кому", "to")), h("th", {}, tr("сумма", "amount"))),
          p.transfers.map((t) => h("tr", { class: t.to === "mally" ? "cur" : "" }, h("td", {}, t.from), h("td", {}, t.to), h("td", {}, num(t.amount)))))),
        h("p", { class: "gap" }, tr(`Со счёта alice на счёт mally ушло ${num(gain)}. Побочный эффект: перевод для carol пропал — к его сумме прилипли байты дополнения и начало склейки.`,
          `${num(gain)} left alice's account for mally's. A side effect: the transfer to carol is lost — the padding bytes and the start of the glue block got stuck to its amount.`)),
      ];
    },
  });
}

export function render(el, d) {
  const a = d.controlled_iv, b = d.length_extension;
  el.append(
    h("p", {}, tr("CBC-MAC — это последний блок шифртекста CBC: метка, которую может вычислить только владелец ключа. Здесь нет настоящих серверов: клиент, сервер и атакующий — функции одной программы. Ключ атакующему неизвестен в обеих частях.",
      "CBC-MAC is the last block of a CBC ciphertext: a tag only the key holder can compute. There are no real servers here: the client, the server and the attacker are functions of one program. The attacker does not know the key in either part.")),
    h("h3", {}, tr("Часть 1. IV выбирает отправитель", "Part 1. The sender chooses the IV")),
    controlledIv(a),
    h("h3", {}, tr("Часть 2. IV фиксирован, но сообщение можно продолжить", "Part 2. The IV is fixed, but the message can be continued")),
    extension(b),
    h("h3", {}, tr("Итог", "Result")),
    kv({ [tr("часть 1", "part 1")]: num(a.accepted ? 1000000 : 0), [tr("часть 2", "part 2")]: num(d.stolen - (a.accepted ? 1000000 : 0)),
      [tr("всего переведено со счёта alice", "total moved out of alice's account")]: num(d.stolen) }),
  );
}
