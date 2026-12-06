// Challenge 9: PKCS#7 appends N bytes of value N so the length becomes a multiple of the block size.
import { tr, h, hexBytes, cell, kv, player } from "./common.js";

const padCells = (bytes, dataLen) => bytes.map((b, i) => cell(b, i >= dataLen ? "k2" : ""));

export function render(el, d) {
  const answer = hexBytes(d.padded);
  el.append(
    h("p", {}, tr("К сообщению дописывается N байтов со значением N — столько, сколько не хватает до границы блока. По последнему байту получатель узнаёт, сколько отрезать.",
      "N bytes of value N are appended to the message — as many as it takes to reach the block boundary. The last byte tells the receiver how many to cut off.")),
    h("h3", {}, tr(`«${d.message}», дополненное до ${d.block_size} байт`, `“${d.message}” padded to ${d.block_size} bytes`)),
    h("div", { class: "cells" }, padCells(answer, d.message.length)),
    h("h3", {}, tr("Как дополнение зависит от длины (блок 16 байт)", "How the padding depends on the length (16-byte block)")),
    player({
      count: d.steps.length,
      start: 12,
      label: (i) => tr(`длина сообщения ${d.steps[i].len}`, `message length ${d.steps[i].len}`),
      render: (i) => {
        const s = d.steps[i], bytes = hexBytes(s.padded);
        return [
          kv({ [tr("сообщение", "message")]: `${s.len} ${tr("байт", "bytes")}`, [tr("дополнение", "padding")]: `${s.pad} × 0x${s.pad.toString(16).padStart(2, "0")}`,
            [tr("итого", "total")]: `${bytes.length} ${tr("байт", "bytes")}` }),
          h("div", { class: "cells" }, padCells(bytes, s.len)),
          s.pad === 16 ? h("p", { style: "margin-top:10px" }, tr("Длина уже кратна блоку — добавляется целый блок дополнения, иначе получатель не отличил бы данные от дополнения.",
            "The length is already a multiple of the block, so a whole block of padding is added — otherwise the receiver could not tell data from padding.")) : null,
        ];
      },
    }),
  );
}
