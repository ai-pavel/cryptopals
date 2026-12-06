// Challenge 31: HMAC-SHA1 with a 50 ms early-exit comparison — the slowest candidate is the right byte.
import { tr, h } from "./common.js";
import { timingAttack, simulationNote } from "./timing_attack.js";

export function render(el, d) {
  el.append(
    h("p", {}, tr("Сервер сравнивает присланную подпись с верной байт за байтом и останавливается на первом расхождении, а после каждого сравнённого байта делает паузу. Чем больше первых байтов угадано, тем позже приходит отказ. Поэтому подпись подбирается по одному байту: 256 вариантов на байт вместо 256²⁰ на всю подпись.",
      "The server compares the signature it received with the valid one byte by byte and stops at the first mismatch, pausing after every byte it compares. The more leading bytes are right, the later the refusal arrives. So the signature is found one byte at a time: 256 options per byte instead of 256²⁰ for the whole signature.")),
    simulationNote(d),
  );
  timingAttack(el, d);
}
