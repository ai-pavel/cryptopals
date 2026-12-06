// Challenge 59: invalid-curve attack — Alice is sent points of small order from curves with another b.
import { tr, h, kv, player, verdict } from "./common.js";
import { bigRow } from "./bignum.js";
import { log2big, num, dec1, knownBits, bitsBar, bitsCaption, residueTable } from "./subgroup.js";

// The order of the base point given in the statement.
const N = 29246302889428143187362802287225875743n;
const curve = (b) => `y² = x³ − 95051·x + ${num(b)}`;

export function render(el, d) {
  const steps = d.steps, cum = knownBits(steps), need = log2big(N);
  const scale = Math.max(need, cum[cum.length - 1]);
  const weak = [...new Set(steps.map((s) => s.b))];
  const product = steps.reduce((acc, s) => acc * BigInt(s.r), 1n);
  const first = { title: "b", cell: (s) => String(s.b) };
  const checks = steps.reduce((acc, s) => acc + s.residue + 1, 0);

  const stage = (i) => {
    const s = steps[i];
    return [
      h("p", {}, tr(`Ева берёт случайную точку на кривой с b = ${s.b} и умножает её на (число точек кривой) / ${num(s.r)}: получается точка h порядка ${num(s.r)}. Алиса умножает h на свой секрет x и подписывает сообщение меткой MAC, ключ которой — координаты результата. Результат — одна из ${num(s.r)} точек 0·h, 1·h, 2·h…; Ева перебирает их, пока MAC не совпадёт.`,
        `Eve takes a random point on the curve with b = ${s.b} and multiplies it by (the number of points on that curve) / ${num(s.r)}: the result is a point h of order ${num(s.r)}. Alice multiplies h by her secret x and tags a message with a MAC keyed by the coordinates of the result. The result is one of the ${num(s.r)} points 0·h, 1·h, 2·h…; Eve tries them until the MAC matches.`)),
      h("div", { class: "chips", style: "margin-bottom:10px" }, weak.map((b) => h("span", { class: `chip ${b === s.b ? "hit" : ""}` },
        `${b === s.b ? "▶ " : ""}${curve(b)}`))),
      bigRow(tr("координата x точки h", "x coordinate of the point h"), s.x),
      h("div", { style: "margin-top:6px" }, verdict(s.on_real_curve, tr("лежит на кривой Алисы", "lies on Alice's curve"),
        tr(`не лежит на кривой Алисы (b = ${num(d.real_b)}) — Алиса этого не проверяет`, `does not lie on Alice's curve (b = ${num(d.real_b)}) — Alice does not check`))),
      h("div", { style: "margin-bottom:8px" }, verdict(s.on_weak_curve, tr(`лежит на кривой с b = ${s.b}`, `lies on the curve with b = ${s.b}`),
        tr(`не лежит на кривой с b = ${s.b}`, `does not lie on the curve with b = ${s.b}`))),
      kv({ [tr("порядок r", "order r")]: num(s.r), "x mod r": num(s.residue), [tr("проверок MAC", "MAC checks")]: num(s.residue + 1),
        [tr("новых бит", "bits gained")]: dec1(Math.log2(s.r)) }),
      bitsBar({ parts: [{ bits: cum[i] }], need, scale, caption: bitsCaption(cum[i], need) }),
      residueTable(steps, i, first),
    ];
  };
  const final = () => [
    h("p", {}, tr(`Произведение ${steps.length} порядков занимает ${d.modulus_bits} бит — больше, чем порядок базовой точки n (${d.n_bits} бит). Остатки задают секрет однозначно, и китайская теорема об остатках склеивает их.`,
      `The product of the ${steps.length} orders takes ${d.modulus_bits} bits — more than the order n of the base point (${d.n_bits} bits). The remainders fix the secret uniquely, and the Chinese Remainder Theorem glues them together.`)),
    bitsBar({ parts: [{ bits: cum[cum.length - 1] }], need, scale, caption: bitsCaption(cum[cum.length - 1], need) }),
    bigRow(tr("произведение порядков", "product of the orders"), product.toString(16)),
    bigRow("n", N.toString(16)),
    bigRow(tr("x (секрет Алисы)", "x (Alice's secret)"), d.secret),
    h("div", { style: "margin:8px 0" }, verdict(d.correct, tr("совпадает с настоящим секретом Алисы (сверено внутри симуляции)", "equals Alice's real secret (compared inside the simulation)"),
      tr("не совпадает с секретом Алисы", "does not equal Alice's secret"))),
    h("div", { style: "margin:0 0 12px" }, verdict(steps.every((s) => !s.on_real_curve && s.on_weak_curve),
      tr("ни одна из отправленных точек не лежала на кривой Алисы", "none of the points sent was on Alice's curve"),
      tr("часть точек лежала на кривой Алисы", "some of the points were on Alice's curve"))),
    kv({ [tr("запросов к Алисе", "queries to Alice")]: d.queries, [tr("проверок MAC всего", "MAC checks in all")]: num(checks) }),
    residueTable(steps, -1, first),
  ];

  el.append(
    h("p", {}, tr("Точки эллиптической кривой складываются по формулам, в которых нет коэффициента b. Поэтому тот, кто не проверяет присланную точку, честно посчитает общий секрет на чужой кривой — той, на которой эта точка лежит. У настоящей кривой почти простое число точек, и маленьких подгрупп в ней нет; у кривых с другим b они есть.",
      "Points of an elliptic curve are added by formulas that do not contain the coefficient b. So whoever does not check the point they receive will faithfully compute the shared secret on a foreign curve — the one that point lies on. The real curve has an almost prime number of points and no useful small subgroups; curves with another b do.")),
    h("h3", {}, tr("Сначала проверяем собственную кривую", "First, check our own curve")),
    kv({ [tr("кривая Алисы", "Alice's curve")]: curve(d.real_b), [tr("порядок базовой точки n, бит", "order n of the base point, bits")]: d.n_bits }),
    h("div", {}, verdict(d.base_order_is_n, tr("n · G = O: базовая точка, умноженная на свой порядок, даёт бесконечно удалённую точку", "n · G = O: the base point times its order gives the point at infinity"),
      tr("n · G ≠ O — в арифметике кривой ошибка", "n · G ≠ O — the curve arithmetic is wrong"))),
    h("div", {}, verdict(d.handshake_ok, tr("обычный обмен ECDH: обе стороны получили одну и ту же точку", "an ordinary ECDH handshake: both sides derived the same point"),
      tr("стороны ECDH получили разные точки", "the two ECDH sides derived different points"))),
    h("h3", {}, tr("Атака: точки с чужих кривых", "The attack: points from other curves")),
    player({ count: steps.length + 1, delay: 1600,
      label: (i) => (i < steps.length ? `b = ${steps[i].b}, r = ${num(steps[i].r)}` : tr("склейка по КТО", "CRT combination")),
      render: (i) => (i < steps.length ? stage(i) : final()) }),
  );
}
