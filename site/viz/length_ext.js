// Shared by challenges 29 and 30: length extension of a secret-prefix MAC built on a Merkle–Damgård hash.
import { tr, h, hexBytes, cell, hex2, kv, player, verdict } from "./common.js";

const BLOCK = 64; // both SHA-1 and MD4 hash 64-byte blocks
const unknown = () => h("span", { class: "cell pad" }, h("span", { class: "c" }, "?"), h("span", { class: "x" }, "??"));
const hex8 = (v) => v.toString(16).padStart(8, "0");

/** MD padding of a message of total bytes: 0x80, zeros up to 56 mod 64, then the bit length in 8 bytes. */
function mdPadding(total, bigEndian) {
  const zeros = (((55 - total) % BLOCK) + BLOCK) % BLOCK;
  const len = Array.from({ length: 8 }, (_, i) => Math.floor((total * 8) / 2 ** (8 * i)) % 256); // little-endian
  return [0x80, ...new Array(zeros).fill(0), ...(bigEndian ? len.reverse() : len)];
}

/** Cells for key ‖ message ‖ glue ‖ extra, with every 64-byte hash block starting on its own line. */
function layout(parts, labelBlocks) {
  const out = [];
  let n = 0;
  for (const [bytes, make] of parts) {
    for (const b of bytes) {
      if (labelBlocks && n % BLOCK === 0) {
        out.push(h("span", { style: `flex-basis:100%;font:11px var(--sans);color:var(--text-muted);${n ? "margin-top:6px" : ""}` },
          tr(`блок хеша ${n / BLOCK + 1} (байты ${n}–${n + BLOCK - 1})`, `hash block ${n / BLOCK + 1} (bytes ${n}–${n + BLOCK - 1})`)));
      }
      out.push(make(b));
      n++;
    }
  }
  return h("div", { class: "cells" }, out);
}

const legend = (withKey) => h("div", { class: "legend" },
  withKey ? h("span", {}, "? — ", tr("байты секретного ключа: их знает только сервер", "bytes of the secret key: only the server knows them")) : null,
  h("span", {}, h("i", { style: "background:var(--series-1)" }), tr("исходное сообщение", "the original message")),
  h("span", {}, h("i", { style: "background:var(--series-4)" }), tr("склеивающее дополнение: 0x80, нули, длина в битах", "glue padding: 0x80, zeros, the bit length")),
  h("span", {}, h("i", { style: "background:var(--series-2)" }), tr("приписанный текст", "the appended text")));

/**
 * opts: name — the hash name, regs — register names, bigEndian — byte order of the registers and of the length,
 * vector — the hash's own test value from the trace (or undefined).
 */
export function lengthExtension(el, d, { name, regs, bigEndian, vector }) {
  const msg = Array.from(d.message, (c) => c.charCodeAt(0)), extra = Array.from(d.extra, (c) => c.charCodeAt(0));
  const tag = hexBytes(d.original_tag);
  const forged = hexBytes(d.forged_message);
  const glueFinal = forged.slice(msg.length, forged.length - extra.length);
  const sameTag = d.steps.every((s) => s.tag === d.steps[0].tag);
  const order = bigEndian ? tr("старший байт первым", "most significant byte first") : tr("младший байт первым", "least significant byte first");

  el.append(
    h("p", {}, tr(`${name} обрабатывает сообщение блоками по 64 байта и после каждого блока обновляет внутреннее состояние — несколько 32-битных регистров. Итоговый хеш — это просто регистры, выписанные подряд. Значит, метку ${name}(ключ ‖ сообщение) можно загрузить обратно в регистры и продолжить хеширование с того места, где сервер остановился, — не зная ключа.`,
      `${name} processes a message in 64-byte blocks and updates its internal state — a few 32-bit registers — after each block. The final hash is simply the registers written out in a row. So the tag ${name}(key ‖ message) can be loaded back into the registers and the hashing continued from where the server stopped — without knowing the key.`)),
    kv({ [tr("сообщение", "message")]: d.message, [tr("хотим приписать", "we want to append")]: d.extra,
      [tr("метка сообщения (известна атакующему)", "the message's tag (known to the attacker)")]: d.original_tag }),

    h("h3", {}, tr("1. Регистры из метки", "1. The registers out of the tag")),
    h("div", { class: "rows" }, d.registers.flatMap((r, i) => [
      h("div", { class: "lab" }, regs[i]),
      h("div", { class: "cells" }, tag.slice(i * 4, i * 4 + 4).map((b) => h("span", { class: `cell k${i + 1}` }, h("span", { class: "x", style: "font-size:12px" }, hex2(b)))),
        h("span", { class: "mono", style: "align-self:center;margin-left:8px;font-size:12px" }, `= 0x${hex8(r)}`))])),
    h("p", { style: "margin-top:8px" }, tr(`Метка из ${tag.length} байт режется на ${regs.length} ${regs.length > 4 ? "регистров" : "регистра"} по 4 байта (${order}). Обычно хеш стартует с фиксированных «магических» чисел; мы стартуем с этих значений.`,
      `The ${tag.length}-byte tag is cut into ${regs.length} registers of 4 bytes each (${order}). Normally the hash starts from fixed “magic” numbers; we start from these values instead.`)),

    h("h3", {}, tr("2. Подбираем длину ключа", "2. Guessing the key length")),
    h("p", {}, tr("Прежде чем выдать метку, сервер дописал к своим данным дополнение: байт 0x80, нули и длину (ключ ‖ сообщение) в битах. Это дополнение должно оказаться внутри нашей подделки на том же месте, а оно зависит от длины ключа, которой мы не знаем. Перебираем длины с нуля и каждую подделку показываем серверу.",
      "Before producing the tag the server appended padding to its data: the byte 0x80, zeros, and the length of (key ‖ message) in bits. That padding must sit inside our forgery at the same place, and it depends on the key length, which we do not know. We try lengths from zero up and show each forgery to the server.")),
    player({
      count: d.steps.length,
      delay: 900,
      label: (i) => tr(`длина ключа ${d.steps[i].key_len}`, `key length ${d.steps[i].key_len}`),
      render: (i) => {
        const s = d.steps[i];
        const before = s.key_len + msg.length;
        const glue = mdPadding(before, bigEndian);
        return [
          kv({ [tr("предполагаемая длина ключа", "key length guessed")]: s.key_len,
            [tr("ключ + сообщение, байт", "key + message, bytes")]: `${s.key_len} + ${msg.length} = ${before}`,
            [tr("длина в битах, записанная в дополнении", "bit length written into the padding")]: `${before * 8} = 0x${(before * 8).toString(16)}`,
            [tr("склеивающее дополнение, байт", "glue padding, bytes")]: s.glue_len,
            [tr("до приписанного текста, байт", "bytes before the appended text")]: `${before + s.glue_len} = ${(before + s.glue_len) / BLOCK} × 64` }),
          h("div", { style: "font-size:12px;color:var(--text-secondary);margin-bottom:4px" },
            tr("Что хешировал бы сервер, будь догадка верной:", "What the server would hash if the guess were right:")),
          layout([[new Array(s.key_len).fill(0), unknown], [msg, (b) => cell(b, "k1")], [glue, (b) => cell(b, "k4")], [extra, (b) => cell(b, "k2")]], true),
          legend(true),
          kv({ [tr("метка подделки", "forged tag")]: s.tag }),
          verdict(s.valid,
            tr(`сервер принял подделку: длина ключа — ${s.key_len} байт`, `the server accepted the forgery: the key is ${s.key_len} bytes long`),
            tr("сервер отклонил: дополнение не на своём месте, длина ключа другая", "the server rejected it: the padding is in the wrong place, the key length is different")),
          sameTag ? h("p", { style: "margin-top:8px" }, tr(`Метка подделки на всех шагах одна и та же: при любой из этих длин ключ, сообщение и дополнение вместе занимают ровно ${before + s.glue_len} байт, а приписанный текст хешируется из одного и того же состояния. От догадки зависит только то, какое сообщение мы отправляем, — сколько нулей в дополнении и какая в нём длина.`,
            `The forged tag is the same at every step: for any of these lengths the key, the message and the padding together take exactly ${before + s.glue_len} bytes, and the appended text is hashed from the same state. The guess changes only the message we send — how many zeros the padding has and which length it carries.`)) : null,
        ];
      },
    }),

    h("h3", {}, tr("3. Подделка, которую принял сервер", "3. The forgery the server accepted")),
    kv({ [tr("попыток", "attempts")]: d.steps.length, [tr("найденная длина ключа, байт", "key length found, bytes")]: d.key_len,
      [tr("длина подделки, байт", "forged message length, bytes")]: `${msg.length} + ${glueFinal.length} + ${extra.length} = ${forged.length}`,
      [tr("метка подделки", "forged tag")]: d.forged_tag }),
    h("div", { style: "font-size:12px;color:var(--text-secondary);margin-bottom:4px" },
      tr("Сообщение, которое отправляет атакующий (ключа в нём, разумеется, нет):", "The message the attacker sends (the key, of course, is not in it):")),
    layout([[msg, (b) => cell(b, "k1")], [glueFinal, (b) => cell(b, "k4")], [extra, (b) => cell(b, "k2")]], false),
    legend(false),
    h("div", { style: "margin-top:8px" }, verdict(d.accepted,
      tr("сервер принял сообщение с «;admin=true» и меткой, вычисленной без ключа", "the server accepted the message with “;admin=true” and a tag computed without the key"),
      tr("сервер отклонил подделку", "the server rejected the forgery"))),
    h("div", { style: "margin-top:4px" }, verdict(d.key_len_correct,
      tr("найденная длина ключа совпала с настоящей", "the key length found equals the real one"),
      tr("найденная длина ключа не совпала с настоящей", "the key length found differs from the real one"))),
    h("p", { style: "margin-top:12px" }, tr("Цена подделки — непечатаемые байты дополнения в середине сообщения. Сервер, который просто ищет в строке «;admin=true», их не заметит.",
      "The price of the forgery is the non-printable padding bytes in the middle of the message. A server that merely looks for “;admin=true” in the string will not notice them.")),
  );
  if (vector) {
    el.append(
      h("h3", {}, tr(`Проверка самого ${name}`, `Checking ${name} itself`)),
      kv({ [tr("вход", "input")]: `"${vector.input}"`, [tr(`наш ${name}`, `our ${name}`)]: vector.value, [tr("эталон", "reference")]: vector.expected }),
      verdict(vector.value === vector.expected, tr("совпадает с эталоном", "matches the reference"), tr("не совпадает с эталоном", "does not match the reference")));
  }
}
