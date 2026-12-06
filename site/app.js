// Site shell: challenge navigation, language choice, loading the trace and the visualization.
import { getUi, setUi, tr } from "./i18n.js";
import { highlightLines } from "./highlight.js";

const $ = (id) => document.getElementById(id);
const pad = (n) => String(n).padStart(2, "0");
const fmtTime = (us) => (us < 1000 ? `${us} µs` : us < 1e6 ? `${(us / 1000).toFixed(1)} ms` : `${(us / 1e6).toFixed(2)} s`);
const el = (tag, props = {}, ...kids) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
};

// localStorage may be unavailable (private mode); every access goes through these.
const store = {
  get(key, fallback = null) {
    try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; }
  },
  set(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private mode */ }
  },
};

const [manifest, glossary] = await Promise.all(
  ["manifest.json", "glossary.json"].map(async (f) => (await fetch(f)).json()));
const sharedCache = {};
let fileTab = 0;

// ---------- theme ----------
const darkQuery = matchMedia("(prefers-color-scheme: dark)");
const currentTheme = () => document.documentElement.dataset.theme || (darkQuery.matches ? "dark" : "light");
function renderTheme() {
  const dark = currentTheme() === "dark";
  const b = $("theme");
  b.textContent = dark ? "☀" : "☾";
  b.title = dark ? tr("Светлая тема", "Light theme") : tr("Тёмная тема", "Dark theme");
  b.setAttribute("aria-label", b.title);
}
$("theme").onclick = () => {
  const next = currentTheme() === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("theme", next); } catch { /* private mode */ }
  renderTheme();
};
darkQuery.addEventListener("change", renderTheme);

// ---------- collapsible sections remember their state ----------
const SECTIONS = ["sec-task", "sec-sol", "sec-viz", "sec-src", "sec-glo"];
const savedSections = store.get("sections", {});
for (const id of SECTIONS) {
  if (id in savedSections) $(id).open = savedSections[id];
  $(id).addEventListener("toggle", () => {
    savedSections[id] = $(id).open;
    store.set("sections", savedSections);
  });
}

// ---------- mobile drawer ----------
function setMenu(open) {
  document.body.classList.toggle("menu-open", open);
  $("menu").setAttribute("aria-expanded", open);
}
$("menu").onclick = () => setMenu(!document.body.classList.contains("menu-open"));
$("backdrop").onclick = () => setMenu(false);

// ---------- glossary terms inside the text ----------
const pop = $("termpop");
let popFor = null;
function showTerm(anchor, id) {
  const entry = glossary.terms[id][getUi()];
  pop.replaceChildren(el("strong", { textContent: entry.term }), entry.text);
  pop.hidden = false;
  const r = anchor.getBoundingClientRect();
  const w = pop.offsetWidth, h = pop.offsetHeight;
  const left = Math.max(12, Math.min(r.left, innerWidth - w - 12));
  const top = r.bottom + 8 + h > innerHeight && r.top - 8 - h > 0 ? r.top - 8 - h : r.bottom + 8;
  pop.style.left = `${left}px`;
  pop.style.top = `${top}px`;
  popFor = anchor;
}
function hideTerm() {
  pop.hidden = true;
  popFor = null;
}
addEventListener("scroll", hideTerm, { passive: true });
addEventListener("keydown", (e) => { if (e.key === "Escape") hideTerm(); });
document.addEventListener("click", (e) => { if (popFor && !e.target.closest(".term")) hideTerm(); });

/** Wraps the first mention of every glossary term inside root with a hoverable definition. */
function linkTerms(root) {
  const ui = getUi();
  const pending = new Map(Object.entries(glossary.terms).map(([id, t]) =>
    [id, new RegExp(`(?<![\\p{L}\\p{N}])(?:${t[ui].match})(?![\\p{L}\\p{N}])`, "iu")]));
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode: (n) => (n.parentElement.closest("pre, code, a, h4, .term") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
  });
  const nodes = [];
  while (walker.nextNode()) nodes.push(walker.currentNode);
  for (let node of nodes) {
    while (node && pending.size) {
      // Earliest match wins; on the same position the longest one does.
      let best = null;
      for (const [id, re] of pending) {
        const m = re.exec(node.data);
        if (m && (!best || m.index < best.m.index || (m.index === best.m.index && m[0].length > best.m[0].length))) best = { id, m };
      }
      if (!best) break;
      const { id, m } = best;
      pending.delete(id);
      const rest = node.splitText(m.index).splitText(m[0].length);
      const span = el("span", { className: "term", tabIndex: 0, textContent: m[0] });
      span.onmouseenter = span.onfocus = () => showTerm(span, id);
      span.onmouseleave = span.onblur = hideTerm;
      span.onclick = () => (popFor === span && !span.matches(":hover") ? hideTerm() : showTerm(span, id));
      span.ondblclick = () => { location.hash = `#/glossary/${id}`; };
      rest.previousSibling.replaceWith(span);
      node = rest;
    }
  }
}

// ---------- routing ----------
function parseHash() {
  const [, n, lang] = location.hash.split("/");
  const solved = manifest.challenges.filter((c) => Object.keys(c.runs).length);
  const ch = manifest.challenges.find((c) => c.n === Number(n) && Object.keys(c.runs).length) || solved[0];
  const want = lang || store.get("lang");
  return { ch, lang: ch && (ch.runs[want] ? want : Object.keys(ch.runs)[0]) };
}

function renderChrome() {
  document.documentElement.lang = getUi();
  document.title = tr("Cryptopals — решения и визуализации", "Cryptopals — solutions and visualizations");
  $("h-task").textContent = tr("Челлендж", "Challenge");
  $("h-sol").textContent = tr("Решение", "Solution");
  $("h-viz").textContent = tr("Визуализация", "Visualization");
  $("h-src").textContent = tr("Исходный код", "Source code");
  $("h-glo").textContent = tr("Глоссарий", "Glossary");
  $("repo").title = tr("Репозиторий на GitHub", "GitHub repository");
  $("repo").setAttribute("aria-label", $("repo").title);
  $("menu").setAttribute("aria-label", tr("Меню", "Menu"));
  $("nav-glossary").replaceChildren(
    el("span", { textContent: tr("Глоссарий", "Glossary") }),
    el("span", { className: "count", textContent: Object.keys(glossary.terms).length }));
  $("nav-glossary").onclick = () => setMenu(false);
  $("glo-all").textContent = tr("Весь глоссарий →", "Full glossary →");
  renderTheme();
  $("uilang").replaceChildren(...["en", "ru"].map((id) => {
    const b = el("button", { textContent: id.toUpperCase() });
    b.setAttribute("aria-pressed", id === getUi());
    b.onclick = () => { setUi(id); render(); };
    return b;
  }));
}

function renderNav(current) {
  const navSets = store.get("navsets", {});
  $("nav").replaceChildren(...manifest.sets.map((set) => {
    const items = manifest.challenges.filter((c) => c.set === set.n);
    const solved = items.filter((c) => Object.keys(c.runs).length).length;
    const box = el("details", {},
      el("summary", {},
        el("span", { className: "name", textContent: `${tr("Набор", "Set")} ${set.n} · ${set.title}` }),
        el("span", { className: "count", textContent: `${solved}/${items.length}` })));
    // The user's own choice wins; otherwise open the sets that have something to show.
    box.open = navSets[set.n] ?? (solved > 0 || current?.set === set.n);
    box.addEventListener("toggle", () => {
      navSets[set.n] = box.open;
      store.set("navsets", navSets);
    });
    for (const c of items) {
      const isSolved = Object.keys(c.runs).length > 0;
      const row = el(isSolved ? "a" : "span", { className: isSolved ? "" : "todo" },
        el("span", { className: "num", textContent: c.n }), el("span", { textContent: c.title }));
      if (isSolved) {
        row.href = `#/${c.n}`;
        row.onclick = () => setMenu(false);
      }
      if (current && c.n === current.n) row.className = "active";
      box.append(row);
    }
    return box;
  }));
}

/** The standalone glossary page: every term, alphabetically, with the challenges that use it. */
function renderGlossaryPage(focusId) {
  const ui = getUi();
  $("g-crumb").textContent = `Cryptopals · ${Object.keys(glossary.terms).length} ${tr("терминов", "terms")}`;
  $("g-title").textContent = tr("Глоссарий", "Glossary");
  $("g-lead").textContent = tr(
    "Понятия, которые встречаются в челленджах, объяснённые простым языком. Под каждым — челленджи, где оно используется.",
    "The concepts that appear in the challenges, explained in plain language. Under each one are the challenges that use it.");
  const usedIn = (id) => manifest.challenges.filter((c) => (glossary.challenges[c.n] ?? []).includes(id));
  const ids = Object.keys(glossary.terms).sort((a, b) =>
    glossary.terms[a][ui].term.localeCompare(glossary.terms[b][ui].term, ui));
  $("g-list").replaceChildren(...ids.flatMap((id) => {
    const entry = glossary.terms[id][ui];
    const used = el("span", { className: "used" }, `${tr("Челленджи", "Challenges")}: `,
      ...usedIn(id).map((c) => el("a", { href: `#/${c.n}`, textContent: c.n, title: c.title })));
    return [
      el("dt", { id: `term-${id}` }, el("a", { href: `#/glossary/${id}`, textContent: entry.term })),
      el("dd", {}, entry.text, used),
    ];
  }));
  const target = focusId && $(`term-${focusId}`);
  if (target) {
    target.scrollIntoView({ block: "start" });
    target.classList.add("flash");
  } else scrollTo(0, 0);
}

function renderSource(files, lang) {
  fileTab = Math.min(fileTab, files.length - 1);
  $("files").replaceChildren(...files.map((f, i) => {
    const b = el("button", { textContent: f.path.split("/").pop(), title: f.path });
    b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", i === fileTab);
    b.onclick = () => { fileTab = i; renderSource(files, lang); };
    return b;
  }));
  $("source").replaceChildren(...highlightLines(files[fileTab].source, lang));

  const copy = $("copy");
  const label = tr("Скопировать код", "Copy code");
  copy.textContent = label;
  copy.className = "copy";
  copy.onclick = async () => {
    const code = files[fileTab].source;
    let ok = true;
    try {
      await navigator.clipboard.writeText(code);
    } catch {
      // Clipboard API is unavailable (e.g. plain http): fall back to a hidden textarea.
      const ta = el("textarea", { value: code });
      ta.style.cssText = "position:fixed;opacity:0";
      document.body.append(ta);
      ta.select();
      ok = document.execCommand("copy");
      ta.remove();
    }
    copy.textContent = ok ? tr("Скопировано ✓", "Copied ✓") : tr("Не удалось скопировать", "Copy failed");
    copy.classList.toggle("done", ok);
    setTimeout(() => { copy.textContent = label; copy.className = "copy"; }, 1500);
  };
}

async function render() {
  hideTerm();
  renderChrome();
  const [, route, arg] = location.hash.split("/");
  const onGlossary = route === "glossary";
  $("page-glossary").hidden = !onGlossary;
  $("page-challenge").hidden = onGlossary;
  $("nav-glossary").classList.toggle("active", onGlossary);
  if (onGlossary) {
    renderNav(null);
    renderGlossaryPage(arg);
    return;
  }
  const { ch, lang } = parseHash();
  renderNav(ch);
  if (!ch) {
    $("title").textContent = tr("Трасс пока нет — запустите python3 build.py", "No traces yet — run python3 build.py");
    return;
  }
  const set = manifest.sets.find((s) => s.n === ch.set);
  $("crumb").textContent = `${tr("Набор", "Set")} ${set.n} · ${set.title} · ${tr("челлендж", "challenge")} ${ch.n}`;
  $("title").textContent = ch.title;

  $("langs").replaceChildren(...manifest.languages.map((l) => {
    const run = ch.runs[l.id];
    const b = el("button", { disabled: !run },
      el("span", { textContent: l.label }),
      el("small", { textContent: run
        ? `${fmtTime(run.elapsed_us)}${run.ok ? "" : ` · ${tr("ошибка", "error")}`}`
        : tr("нет решения", "no solution") }));
    b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", l.id === lang);
    b.onclick = () => {
      store.set("lang", l.id);
      location.hash = `#/${ch.n}/${l.id}`;
    };
    return b;
  }));

  // Statement and solution write-up: Russian if a translation exists, otherwise English.
  // Statements are produced by fetch_challenges.py through a tag whitelist; write-ups are hand-written.
  const fragment = async (dir) => {
    for (const l of getUi() === "ru" ? ["ru", "en"] : ["en"]) {
      const r = await fetch(`${dir}/c${pad(ch.n)}.${l}.html`);
      if (r.ok) return r.text();
    }
    return null;
  };
  const [task, sol] = await Promise.all([fragment("challenges"), fragment("solutions")]);
  if (task) $("task").innerHTML = task;
  else $("task").textContent = tr("Условие не скачано — запустите python3 fetch_challenges.py", "Statement not downloaded — run python3 fetch_challenges.py");
  if (sol) $("sol").innerHTML = sol;
  else $("sol").textContent = tr("Разбор решения ещё не написан.", "The solution write-up is not written yet.");
  linkTerms($("task"));
  linkTerms($("sol"));
  $("origin").href = `https://cryptopals.com/sets/${ch.set}/challenges/${ch.n}${ch.set === 8 ? ".txt" : ""}`;
  $("origin").textContent = tr("Оригинал на cryptopals.com", "Original at cryptopals.com");

  // Glossary: the concepts this challenge relies on, explained in plain language.
  $("glo").replaceChildren(...(glossary.challenges[ch.n] ?? []).flatMap((id) => {
    const entry = glossary.terms[id][getUi()];
    return [el("dt", {}, el("a", { href: `#/glossary/${id}`, textContent: entry.term })), el("dd", { textContent: entry.text })];
  }));

  const trace = await (await fetch(`traces/${lang}/c${pad(ch.n)}.json`)).json();
  sharedCache[lang] ??= await (await fetch(`traces/${lang}/shared.json`)).json();

  const answer = JSON.stringify(trace.answer);
  $("status").replaceChildren(
    el("span", { className: trace.ok ? "ok" : "bad", textContent: trace.ok
      ? tr("✓ Ответ верный, трасса совпадает с эталоном", "✓ Correct answer, trace matches the reference")
      : `✗ ${trace.problems.join("; ")}` }),
    ` · ${tr("ответ", "answer")}: `,
    el("code", { textContent: answer.length > 90 ? answer.slice(0, 90) + "…" : answer }));

  const viz = $("viz");
  viz.replaceChildren();
  try {
    const mod = await import(`./viz/c${pad(ch.n)}.js`);
    mod.render(viz, trace.data);
  } catch (e) {
    viz.textContent = `${tr("Визуализация для этого челленджа ещё не написана", "No visualization for this challenge yet")} (${e.message}).`;
  }
  renderSource([{ path: trace.source_path, source: trace.source }, ...sharedCache[lang]], lang);
}

addEventListener("hashchange", () => { fileTab = 0; render(); });
render();
