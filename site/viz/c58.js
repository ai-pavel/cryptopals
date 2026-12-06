// Challenge 58: Pollard's kangaroo — a logarithm known to lie in an interval costs about the square root
// of its size; then the residues from small subgroups plus a kangaroo for the rest give Bob's secret.
import { tr, h, kv, player, verdict } from "./common.js";
import { bigRow, toBig } from "./bignum.js";
import { party, parties, line } from "./parties.js";
import { log2big, num, dec1, knownBits, bitsBar, bitsCaption, residueTable } from "./subgroup.js";

// The order of g given in the statement.
const Q = 335062023296420808191071248367701059461n;
const SUP = "⁰¹²³⁴⁵⁶⁷⁸⁹";
const pow2 = (n) => `2${String(n).replace(/\d/g, (c) => SUP[c])}`;
const meanJump = (k) => Math.round((2 ** k - 1) / k);

const SVG = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}

/** A hand-drawn scheme (not data from the run): the tame path above the axis, the wild one below. */
function schematic() {
  const W = 480, Y = 60, x = (v) => 14 + v * 4.5;
  const tame = [60, 68, 72, 80, 82, 90, 96];
  const wild = [23, 31, 33, 41, 45, 53, 56, 64, 72, 80, 82, 90, 96];
  const arcs = (pts, cls, up) => pts.slice(1).map((to, i) => {
    const a = x(pts[i]), b = x(to), r = (b - a) / 2;
    return svg("path", { class: cls, d: `M${a} ${Y} A${r} ${r} 0 0 ${up ? 1 : 0} ${b} ${Y}` });
  });
  const label = (v, y, text, cls = "") => svg("text", { x: x(v), y, "text-anchor": "middle", class: cls }, text);
  const dot = (v) => svg("circle", { class: "dot", cx: x(v), cy: Y, r: 3 });
  return h("div", { class: "roo" },
    svg("svg", { viewBox: `0 0 ${W} 120`, role: "img", "aria-label": tr("Схема: пути ручного и дикого кенгуру сходятся", "Scheme: the paths of the tame and the wild kangaroo merge") },
      svg("line", { class: "axis", x1: x(0), y1: Y, x2: x(100), y2: Y }),
      ...arcs(tame, "tame", true), ...arcs(wild, "wild", false),
      dot(0), dot(23), dot(60), dot(72), dot(96),
      label(0, Y + 30, "a"), label(23, Y - 10, "x = ?", "strong"), label(60, Y + 30, "b"),
      label(72, Y - 28, tr("встреча", "meet"), "strong"), label(93, Y - 28, tr("ловушка", "trap"), "strong"),
      label(40, 12, tr("ручной: сплошная, сверху", "tame: solid, above")),
      label(40, 114, tr("дикий: пунктир, снизу", "wild: dashed, below"))),
    h("p", { style: "font-size:12px" }, tr("Схема, не данные прогона. Ручной кенгуру стартует из известной точки b и после N прыжков ставит ловушку. Дикий стартует из неизвестной точки x. Длина прыжка зависит только от места, где кенгуру стоит, поэтому, попав на след ручного, дикий дальше повторяет его путь и приходит в ловушку. Разность пройденных расстояний выдаёт x.",
      "A scheme, not data from the run. The tame kangaroo starts from the known point b and sets a trap after N jumps. The wild one starts from the unknown point x. The length of a jump depends only on where the kangaroo stands, so once the wild one lands on a footprint of the tame one it repeats the same path and ends in the trap. The difference of the distances travelled reveals x.")));
}

function sampleCard(s) {
  const total = s.tame_steps + s.wild_steps, range = 2 ** s.range_bits;
  return party(tr(`Показатель в [0, ${pow2(s.range_bits)}]`, `Index in [0, ${pow2(s.range_bits)}]`), [
    line(false, tr("найден показатель: ", "index found: "), num(s.index)),
    line(false, `k = ${s.k}, `, tr("средний прыжок ≈ ", "mean jump ≈ "), num(meanJump(s.k))),
    line(false, tr("прыжков ручного: ", "tame jumps: "), num(s.tame_steps)),
    line(false, tr("прыжков дикого: ", "wild jumps: "), num(s.wild_steps)),
    line(false, tr("всего прыжков: ", "jumps in all: "), num(total)),
    line(false, tr("размер интервала: ", "interval size: "), num(range), ` (√ = ${num(Math.round(Math.sqrt(range)))})`),
    h("p", { class: "hint" }, tr(`Это в ${num(Math.round(range / total))} раз меньше, чем перебор всего интервала.`,
      `That is ${num(Math.round(range / total))} times less than trying the whole interval.`)),
    h("div", { style: "margin-top:6px" }, verdict(s.correct, tr("g в этой степени равно y", "g to this power equals y"), tr("g в этой степени не равно y", "g to this power does not equal y"))),
  ]);
}

export function render(el, d) {
  const steps = d.steps, cum = knownBits(steps), need = log2big(Q);
  const r = steps.reduce((acc, s) => acc * BigInt(s.r), 1n);
  const known = cum[cum.length - 1], rest = log2big((Q - 1n) / r);
  const n = toBig(d.residue), m = toBig(d.kangaroo.m), x = n + m * r;
  const kg = d.kangaroo, total = kg.tame_steps + kg.wild_steps;
  const twoBars = (withKangaroo) => bitsBar({ parts: [{ bits: known }, withKangaroo ? { bits: rest, alt: true } : null].filter(Boolean), need, scale: need,
    caption: withKangaroo
      ? tr(`${dec1(known)} бит из подгрупп (сплошная часть) + ${dec1(rest)} бит от кенгуру (штриховка) = все ${dec1(need)}`,
        `${dec1(known)} bits from the subgroups (solid) + ${dec1(rest)} bits from the kangaroo (hatched) = all ${dec1(need)}`)
      : bitsCaption(known, need) });

  const stage = (i) => {
    const s = steps[i];
    return [
      h("p", {}, tr(`Тот же приём, что в челлендже 57: элемент порядка ${num(s.r)} вместо открытого ключа, перебор степеней до совпадения MAC. Получаем x mod ${num(s.r)} = ${num(s.residue)}.`,
        `The same trick as in challenge 57: an element of order ${num(s.r)} in place of a public key, powers tried until the MAC matches. This gives x mod ${num(s.r)} = ${num(s.residue)}.`)),
      kv({ r: num(s.r), "x mod r": num(s.residue), [tr("проверок MAC", "MAC checks")]: num(s.tries), [tr("новых бит", "bits gained")]: dec1(Math.log2(s.r)) }),
      bitsBar({ parts: [{ bits: cum[i] }], need, scale: need, caption: bitsCaption(cum[i], need) }),
      residueTable(steps, i),
    ];
  };
  const gap = () => [
    h("p", {}, tr(`Малые множители кончились: их всего ${steps.length}, и произведение r занимает ${d.known_bits} бит из ${d.q_bits}. Известно x = n + m · r, где n — склеенный по КТО остаток, а m — неизвестное число от 0 до (q − 1) / r, то есть ${d.range_bits}-битное. Перебирать ${pow2(d.range_bits)} значений долго, но m — это показатель в коротком интервале: y · g⁻ⁿ = (gʳ)ᵐ. Как раз задача для кенгуру.`,
      `The small factors have run out: there are only ${steps.length}, and the product r takes ${d.known_bits} bits of ${d.q_bits}. We know x = n + m · r, where n is the remainder glued by the CRT and m is an unknown number from 0 to (q − 1) / r, that is, a ${d.range_bits}-bit one. Trying ${pow2(d.range_bits)} values is slow, but m is an index in a short interval: y · g⁻ⁿ = (gʳ)ᵐ. Exactly a job for the kangaroo.`)),
    twoBars(false),
    bigRow(tr("r (произведение множителей)", "r (product of the factors)"), r.toString(16)),
    bigRow("n = x mod r", d.residue),
    bigRow(tr("(q − 1) / r, граница для m", "(q − 1) / r, the bound for m"), ((Q - 1n) / r).toString(16)),
    residueTable(steps, -1),
  ];
  const catchIt = () => [
    h("p", {}, tr("Кенгуру ищет m по основанию g′ = gʳ в интервале [0, (q − 1) / r]. Затем x = n + m · r.",
      "The kangaroo looks for m to the base g′ = gʳ in the interval [0, (q − 1) / r]. Then x = n + m · r.")),
    kv({ k: kg.k, [tr("средний прыжок", "mean jump")]: `≈ ${num(meanJump(kg.k))}`, [tr("прыжков ручного", "tame jumps")]: num(kg.tame_steps),
      [tr("прыжков дикого", "wild jumps")]: num(kg.wild_steps), [tr("всего", "in all")]: num(total),
      [tr("размер интервала", "interval size")]: num((Q - 1n) / r) }),
    twoBars(true),
    bigRow("m", d.kangaroo.m), bigRow(tr("x = n + m · r (секрет Боба)", "x = n + m · r (Bob's secret)"), d.secret),
    h("div", { style: "margin-top:8px" }, verdict(x === toBig(d.secret), tr("n + m · r пересчитано в браузере и совпало", "n + m · r recomputed in your browser — it matches"),
      tr("пересчёт в браузере дал другое число", "the recomputation in the browser gave a different number"))),
    h("div", {}, verdict(d.correct, tr("совпадает с настоящим секретом Боба (сверено внутри симуляции)", "equals Bob's real secret (compared inside the simulation)"),
      tr("не совпадает с секретом Боба", "does not equal Bob's secret"))),
  ];
  const count = steps.length + 2;

  el.append(
    h("p", {}, tr("Дискретный логарифм, про который известно, что он лежит в интервале [a, b], можно найти примерно за квадратный корень из длины интервала — и без большой таблицы в памяти.",
      "A discrete logarithm known to lie in an interval [a, b] can be found in about the square root of the interval's length — and without a large table in memory.")),
    schematic(),
    h("h3", {}, tr("Два примера из условия", "The two samples from the statement")),
    parties(d.samples.map(sampleCard)),
    h("h3", {}, tr("Снова Боб: подгруппы дают только часть секрета", "Bob again: the subgroups give only part of the secret")),
    player({ count, delay: 1800,
      label: (i) => (i < steps.length ? `r = ${num(steps[i].r)}` : i === steps.length ? tr("что осталось", "what is left") : tr("кенгуру", "kangaroo")),
      render: (i) => (i < steps.length ? stage(i) : i === steps.length ? gap() : catchIt()) }),
  );
}
