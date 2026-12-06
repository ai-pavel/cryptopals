// Challenge 57: small-subgroup confinement — Bob's secret is learned modulo one small prime at a time.
import { tr, h, kv, player, verdict } from "./common.js";
import { bigRow } from "./bignum.js";
import { log2big, num, dec1, knownBits, bitsBar, bitsCaption, residueTable } from "./subgroup.js";

// The order of g given in the statement.
const Q = 236234353446506858198510045061214171961n;

export function render(el, d) {
  const steps = d.steps, cum = knownBits(steps), need = log2big(Q);
  const scale = Math.max(need, cum[cum.length - 1]);
  const unused = d.factors.filter((f) => !steps.some((s) => s.r === f));
  const product = steps.reduce((acc, s) => acc * BigInt(s.r), 1n);
  const naive = steps.reduce((acc, s) => acc + s.r, 0);

  const stage = (i) => {
    const s = steps[i];
    return [
      h("p", {}, tr(`Ева отправляет Бобу вместо открытого ключа число h порядка ${num(s.r)}: у него всего ${num(s.r)} различных степеней. Боб считает K = hˣ mod p и подписывает сообщение меткой MAC с ключом K. Ева перебирает h⁰, h¹, h²… и на каждом шаге сверяет MAC. Совпало на степени ${num(s.residue)} — значит, x mod ${num(s.r)} = ${num(s.residue)}.`,
        `Eve sends Bob, in place of a public key, a number h of order ${num(s.r)}: it has only ${num(s.r)} different powers. Bob computes K = hˣ mod p and tags a message with a MAC keyed by K. Eve goes through h⁰, h¹, h²… and compares the MAC at every step. It matched at power ${num(s.residue)} — so x mod ${num(s.r)} = ${num(s.residue)}.`)),
      kv({ r: num(s.r), "x mod r": num(s.residue), [tr("проверок MAC", "MAC checks")]: num(s.tries),
        [tr("новых бит", "bits gained")]: dec1(Math.log2(s.r)) }),
      bitsBar({ parts: [{ bits: cum[i] }], need, scale, caption: bitsCaption(cum[i], need) }),
      residueTable(steps, i),
    ];
  };
  const final = () => [
    h("p", {}, tr(`Произведение ${steps.length} использованных множителей больше q, поэтому остатки задают x однозначно. Китайская теорема об остатках склеивает их в одно число.`,
      `The product of the ${steps.length} factors used is larger than q, so the remainders fix x uniquely. The Chinese Remainder Theorem glues them into one number.`)),
    bitsBar({ parts: [{ bits: cum[cum.length - 1] }], need, scale, caption: bitsCaption(cum[cum.length - 1], need) }),
    bigRow(tr("произведение r", "product of the r"), product.toString(16)),
    bigRow("q", Q.toString(16)),
    bigRow(tr("x (секрет Боба)", "x (Bob's secret)"), d.secret),
    h("div", { style: "margin:8px 0" }, verdict(d.correct, tr("совпадает с настоящим секретом Боба (сверено внутри симуляции)", "equals Bob's real secret (compared inside the simulation)"),
      tr("не совпадает с секретом Боба", "does not equal Bob's secret"))),
    h("div", { style: "margin:0 0 12px" }, verdict(product > Q, tr("произведение r больше q (пересчитано в браузере)", "the product of the r exceeds q (recomputed in your browser)"),
      tr("произведение r не больше q", "the product of the r does not exceed q"))),
    kv({ [tr("запросов к Бобу", "queries to Bob")]: d.queries, [tr("проверок MAC всего", "MAC checks in all")]: num(d.mac_checks),
      [tr("худший случай (сумма r)", "worst case (sum of the r)")]: num(naive) }),
    h("p", {}, tr(`Цена — сумма остатков, а не их произведение: каждый множитель перебирается отдельно. Перебор самого x потребовал бы порядка 2¹²⁸ попыток.${unused.length ? ` Найдены, но не понадобились: ${unused.map(num).join(", ")}.` : ""}`,
      `The cost is the sum of the remainders, not their product: every factor is searched on its own. Searching for x itself would take on the order of 2¹²⁸ attempts.${unused.length ? ` Found but not needed: ${unused.map(num).join(", ")}.` : ""}`)),
    residueTable(steps, -1),
  ];

  el.append(
    h("p", {}, tr("Секрет Боба x — число меньше q. Числа по модулю p образуют группу из p − 1 элементов, и кроме большой подгруппы порядка q в ней есть маленькие: по одной на каждый малый простой делитель r числа (p − 1) / q. Если подсунуть Бобу элемент такой подгруппы, его ответ будет зависеть только от x mod r.",
      "Bob's secret x is a number below q. The numbers modulo p form a group of p − 1 elements, and besides the large subgroup of order q it has small ones: one for every small prime factor r of (p − 1) / q. If Bob is handed an element of such a subgroup, his answer depends only on x mod r.")),
    kv({ [tr("длина q, бит", "q length, bits")]: d.q_bits,
      [tr("подходящих множителей меньше 2¹⁶", "usable factors below 2¹⁶")]: d.factors.length,
      [tr("использовано", "used")]: steps.length }),
    player({ count: steps.length + 1, delay: 1600,
      label: (i) => (i < steps.length ? `r = ${num(steps[i].r)}` : tr("склейка по КТО", "CRT combination")),
      render: (i) => (i < steps.length ? stage(i) : final()) }),
  );
}
