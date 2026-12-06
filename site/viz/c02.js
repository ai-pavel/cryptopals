// Challenge 2: byte-wise XOR of two equal-length buffers.
import { tr, h, hexBytes, hex2, bits, chr, cell } from "./common.js";

export function render(el, d) {
  const a = hexBytes(d.a), b = hexBytes(d.b), out = hexBytes(d.out);
  const detail = h("div", { class: "card", style: "display:inline-block;margin-top:16px;white-space:pre" });
  const rows = [["A", a], ["B", b], ["A ⊕ B", out]].map(([name, bytes]) => ({ name, bytes, cells: bytes.map((x) => cell(x)) }));
  const select = (i) => {
    rows.forEach((r) => r.cells.forEach((c, j) => c.classList.toggle("hl", j === i)));
    detail.textContent =
      `${tr("байт", "byte")} ${i}\n  A      ${bits(a[i])}  ${hex2(a[i])}  ${chr(a[i])}\n  B      ${bits(b[i])}  ${hex2(b[i])}  ${chr(b[i])}\n  A ⊕ B  ${bits(out[i])}  ${hex2(out[i])}  ${chr(out[i])}`;
  };
  rows.forEach((r) => r.cells.forEach((c, i) => { c.onmouseenter = () => select(i); }));
  el.append(
    h("p", {}, tr("XOR применяется к каждой паре байтов независимо: бит результата равен 1, когда биты операндов различаются. Наведите на столбец, чтобы увидеть биты.",
      "XOR is applied to each pair of bytes independently: a result bit is 1 when the operand bits differ. Hover a column to see the bits.")),
    h("div", { class: "rows" }, rows.flatMap((r) => [h("div", { class: "lab" }, r.name), h("div", { class: "cells" }, r.cells)])),
    detail,
  );
  select(0);
}
