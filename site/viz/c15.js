// Challenge 15: PKCS#7 validation — the last byte N must be 1..16 and the last N bytes must all equal N.
import { tr, h, hexBytes, cell, verdict } from "./common.js";

export function render(el, d) {
  const reasons = {
    ok: tr("дополнение корректно", "padding is valid"),
    bad_length: tr("длина не кратна размеру блока", "length is not a multiple of the block size"),
    bad_value: tr("последний байт вне диапазона 1…16", "the last byte is outside 1…16"),
    mismatch: tr("последние N байтов не равны N", "the last N bytes are not all N"),
  };
  el.append(
    h("p", {}, tr("Проверка читает последний байт N и требует, чтобы последние N байтов все были равны N. Любое отклонение — ошибка, а не «попробуем угадать».",
      "The check reads the last byte N and requires the last N bytes to all equal N. Any deviation is an error, not a reason to guess.")),
    h("ul", { class: "cases" }, d.steps.map((s) => {
      const bytes = hexBytes(s.input), n = bytes.at(-1);
      const claimed = n >= 1 && n <= 16 ? n : 0; // bytes the last byte claims to be padding
      return h("li", {},
        h("div", { class: "cells" }, bytes.map((b, i) => cell(b, i >= bytes.length - claimed ? (b === n ? "k3" : "k8") : ""))),
        h("div", { style: "margin-top:4px" }, verdict(s.valid, reasons.ok, reasons[s.reason]),
          s.valid ? ` → «${s.stripped}»` : ""));
    })),
  );
}
