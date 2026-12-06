// Protocol walkthroughs of Set 5: columns for the parties and a table of steps.
import { h } from "./common.js";

/** One participant (or the public channel): a titled box with lines of what it knows. */
export function party(title, lines, cls = "") {
  return h("div", { class: `party ${cls}` }, h("h4", {}, title), [lines].flat(Infinity));
}

/** Boxes side by side; they stack on a narrow screen. */
export const parties = (...boxes) => h("div", { class: "parties" }, boxes.flat(Infinity));

/** A line inside a party box. Fresh lines of the current step carry a "●" mark, not only a style. */
export function line(isNew, ...content) {
  return h("div", { class: `line ${isNew ? "new" : ""}` }, isNew ? "● " : null, content.flat(Infinity));
}

/** base^exp with a real superscript. */
export const pw = (base, exp) => [String(base), h("sup", {}, String(exp))];

/**
 * A table whose rows are steps. head: column titles; rows: arrays of cells;
 * current: index of the highlighted row (marked with "▶"), rows after it are dimmed; -1 for none.
 */
export function stepTable(head, rows, current = -1, cls = "") {
  return h("div", { class: "scroll" }, h("table", { class: `steps ${cls}` },
    h("thead", {}, h("tr", {}, h("th", {}, ""), head.map((t) => h("th", {}, t)))),
    h("tbody", {}, rows.map((cells, i) =>
      h("tr", { class: i === current ? "cur" : current >= 0 && i > current ? "later" : "" },
        h("td", { class: "mark" }, i === current ? "▶" : ""), cells.map((c) => h("td", {}, c)))))));
}
