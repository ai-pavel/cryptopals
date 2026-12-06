// Shared building blocks of the visualizations.
import { tr } from "../i18n.js";
export { tr };
export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el[k] = v;
    else if (k === "style") el.style.cssText = v;
    else el.setAttribute(k, v);
  }
  el.append(...kids.flat().filter((x) => x !== null && x !== undefined && x !== false));
  return el;
}
export const hexBytes = (hex) => Array.from({ length: hex.length / 2 }, (_, i) => parseInt(hex.substr(i * 2, 2), 16));
export const strBytes = (s) => Array.from(s, (c) => c.charCodeAt(0));
export const hex2 = (b) => b.toString(16).padStart(2, "0");
export const bits = (v, n = 8) => v.toString(2).padStart(n, "0");
export const chr = (b) => (b === 32 ? "␣" : b > 32 && b < 127 ? String.fromCharCode(b) : b === 10 ? "↵" : "·");
export const text = (bytes) => bytes.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : b === 10 ? "\n" : "·")).join("");
export const keyLabel = (k) => `0x${hex2(k)} «${chr(k)}»`;

export function kv(pairs) {
  return h("div", { class: "kv" }, Object.entries(pairs).map(([k, v]) =>
    h("div", {}, h("span", { class: "k" }, k), h("span", { class: "v" }, String(v)))));
}

// A byte cell: character on top, hex below; cls is e.g. k1..k8 for a colour mark.
export function cell(b, cls = "") {
  return h("span", { class: `cell ${cls}` }, h("span", { class: "c" }, chr(b)), h("span", { class: "x" }, hex2(b)));
}

/**
 * A bar chart with a tooltip and bar selection.
 * items: [{label, value, tip}], mark is the index of the highlighted bar (the winner),
 * selected is the index of the chosen bar, onSelect(i) fires on click.
 */
export function barChart({ title, items, mark = -1, markNote, selected = -1, onSelect, height = 180, xLabels }) {
  const values = items.map((d) => d.value);
  const max = Math.max(0, ...values), min = Math.min(0, ...values);
  const span = max - min || 1;
  const y = (v) => ((max - v) / span) * 100; // % from the top
  const root = h("div", { class: `chart ${items.length <= 60 ? "sparse" : ""}` });
  if (title) root.append(h("div", { class: "title" }, title));
  const tip = h("div", { class: "tip", style: "display:none" });
  const plot = h("div", { class: "plot", style: `height:${height}px` });
  const cols = items.map((d, i) => {
    const top = Math.min(y(d.value), y(0)), ht = Math.abs(y(d.value) - y(0));
    const col = h("div", { class: `col ${i === mark ? "mark" : ""} ${i === selected ? "sel" : ""}` },
      h("div", { class: "bar", style: `top:${top}%;height:${Math.max(ht, 0.6)}%` }));
    col.onmouseenter = () => {
      tip.textContent = d.tip ?? `${d.label}: ${d.value}`;
      tip.style.display = "";
      tip.style.left = `${col.offsetLeft + plot.offsetLeft + col.offsetWidth / 2}px`;
      tip.style.top = `${plot.offsetTop}px`;
    };
    col.onclick = () => {
      cols.forEach((c) => c.classList.remove("sel"));
      col.classList.add("sel");
      onSelect?.(i);
    };
    return col;
  });
  plot.onmouseleave = () => { tip.style.display = "none"; };
  plot.append(...cols);
  const wrap = h("div", { style: "position:relative" }, plot,
    h("div", { class: "zero", style: `top:${y(0)}%` }),
    h("div", { class: "tick", style: "top:0" }, String(max)),
    min < 0 ? h("div", { class: "tick", style: "top:100%" }, String(min)) : null,
    min < 0 && y(0) > 12 && y(0) < 88 ? h("div", { class: "tick", style: `top:${y(0)}%` }, "0") : null);
  root.append(wrap, tip);
  if (xLabels) root.append(h("div", { class: "xaxis" }, xLabels.map((l) => h("span", {}, l))));
  if (markNote) root.append(h("div", { class: "note" }, h("i"), markNote));
  return root;
}

/**
 * Step player: ⏮ ◀ ▶ ▶| ⏭, a scrubber and a speed switch around a stage that shows one step.
 * render(i) returns the nodes for step i; label(i) is an optional short caption.
 */
export function player({ count, render, label, start = 0, delay = 700 }) {
  const stage = h("div", { class: "stage" });
  const pos = h("span", { class: "pos" });
  const slider = h("input", { type: "range", min: 0, max: Math.max(count - 1, 0), value: start, "aria-label": tr("Шаг", "Step") });
  let i = start, timer = null, speed = 1;

  const go = (n) => {
    i = Math.max(0, Math.min(count - 1, n));
    slider.value = i;
    pos.textContent = `${tr("Шаг", "Step")} ${i + 1} / ${count}${label ? ` · ${label(i)}` : ""}`;
    stage.replaceChildren(...[].concat(render(i)).filter((x) => x !== null && x !== undefined && x !== false));
  };
  const stop = () => {
    clearInterval(timer);
    timer = null;
    playBtn.textContent = "▶";
    playBtn.title = tr("Воспроизвести", "Play");
  };
  const play = () => {
    if (i >= count - 1) go(0);
    playBtn.textContent = "⏸";
    playBtn.title = tr("Пауза", "Pause");
    timer = setInterval(() => {
      if (!root.isConnected || i >= count - 1) stop(); // the page moved on or the run is over
      else go(i + 1);
    }, delay / speed);
  };
  const button = (text, title, fn) => h("button", { type: "button", title, "aria-label": title, onclick: fn }, text);
  const playBtn = button("▶", tr("Воспроизвести", "Play"), () => (timer ? stop() : play()));
  const speedBtn = button("1×", tr("Скорость", "Speed"), () => {
    speed = speed >= 8 ? 1 : speed * 2;
    speedBtn.textContent = `${speed}×`;
    if (timer) { stop(); play(); }
  });
  slider.oninput = () => { stop(); go(Number(slider.value)); };

  const root = h("div", { class: "player", tabindex: 0 },
    h("div", { class: "controls" },
      button("⏮", tr("В начало", "First step"), () => { stop(); go(0); }),
      button("◀", tr("Назад", "Previous step"), () => { stop(); go(i - 1); }),
      playBtn,
      button("▶▏", tr("Вперёд", "Next step"), () => { stop(); go(i + 1); }),
      button("⏭", tr("В конец", "Last step"), () => { stop(); go(count - 1); }),
      slider, speedBtn),
    pos, stage);
  root.onkeydown = (e) => {
    if (e.target === slider) return;
    if (e.key === "ArrowRight") { stop(); go(i + 1); }
    else if (e.key === "ArrowLeft") { stop(); go(i - 1); }
    else if (e.key === " ") { e.preventDefault(); timer ? stop() : play(); }
  };
  go(start);
  return root;
}

/** A row of 16-byte blocks as chips. color(block, i) returns a series number 1..8 or 0 for neutral. */
export function blockChips(blocks, { text = (b) => b.match(/.{8}/g).join(" "), color, note = () => "" } = {}) {
  if (!color) {
    // Default: every group of identical blocks gets its own colour.
    const seen = new Map();
    for (const b of blocks) seen.set(b, (seen.get(b) ?? 0) + 1);
    const groups = [...seen].filter(([, c]) => c > 1).map(([b]) => b);
    color = (b) => groups.indexOf(b) + 1;
    note = (b) => (seen.get(b) > 1 ? `  ×${seen.get(b)}` : "");
  }
  return h("div", { class: "chips" }, blocks.map((b, i) => {
    const c = color(b, i);
    return h("span", { class: "chip", style: c ? `border-left-color:var(--series-${((c - 1) % 8) + 1})` : "" },
      `${String(i).padStart(2, " ")}  ${text(b, i)}${note(b, i)}`);
  }));
}

/** Verdict with an icon and a label, never colour alone. */
export const verdict = (ok, textOk, textBad) =>
  h("span", { class: ok ? "good" : "bad" }, ok ? `✓ ${textOk}` : `✗ ${textBad}`);
