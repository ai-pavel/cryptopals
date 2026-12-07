// Site shell: challenge navigation, language choice, loading the trace and the visualization.
import { getUi, setUi, tr } from "./i18n.js";
import { highlightLines } from "./highlight.js";
import { langIcon } from "./icons.js";

const $ = (id) => document.getElementById(id);
const pad = (n) => String(n).padStart(2, "0");
// Times are whole microseconds, so a run shorter than one microsecond is recorded as 0.
const fmtTime = (us) => (us < 1 ? "< 1 µs" : us < 1000 ? `${us} µs` : us < 1e6 ? `${(us / 1000).toFixed(1)} ms` : `${(us / 1e6).toFixed(2)} s`);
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
let query = "";   // the sidebar search box
const titleOf = (x) => (getUi() === "ru" && x.title_ru) || x.title;
const isSolved = (c) => Object.keys(c.runs).length > 0;
const solvedList = manifest.challenges.filter(isSolved);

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
  // Code samples are skipped, except when the whole text is one <pre> (the plain-text statements of set 8).
  const onePre = root.children.length === 1 && root.firstElementChild.tagName === "PRE";
  const skip = onePre ? "code, a, h4, .term" : "pre, code, a, h4, .term";
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode: (n) => (n.parentElement.closest(skip) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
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
  const ch = solvedList.find((c) => c.n === Number(n)) || solvedList[0];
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
  $("search").placeholder = tr("Поиск: номер или название", "Search: number or title");
  $("search").setAttribute("aria-label", $("search").placeholder);
  $("home-link").title = tr("На главную", "Home");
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

let navCurrent = null;   // the challenge highlighted in the sidebar, if any
function renderNav(current) {
  navCurrent = current;
  const navSets = store.get("navsets", {});
  const q = query.trim().toLowerCase();
  const matches = (c) => !q || String(c.n) === q || `${c.n} ${c.title} ${c.title_ru}`.toLowerCase().includes(q);
  const boxes = manifest.sets.map((set) => {
    const all = manifest.challenges.filter((c) => c.set === set.n);
    const items = all.filter(matches);
    if (!items.length) return null;
    const solved = all.filter(isSolved).length;
    const box = el("details", {},
      el("summary", {},
        el("span", { className: "name", textContent: `${tr("Набор", "Set")} ${set.n} · ${titleOf(set)}` }),
        el("span", { className: "count", textContent: `${solved}/${all.length}` })));
    // While searching every match is shown; otherwise the user's own choice wins,
    // and by default the sets that have something to show are open.
    box.open = q ? true : navSets[set.n] ?? (solved > 0 || current?.set === set.n);
    box.addEventListener("toggle", () => {
      if (q) return;
      navSets[set.n] = box.open;
      store.set("navsets", navSets);
    });
    for (const c of items) {
      const row = el(isSolved(c) ? "a" : "span", { className: isSolved(c) ? "" : "todo" },
        el("span", { className: "num", textContent: c.n }), el("span", { textContent: titleOf(c) }));
      if (isSolved(c)) {
        row.href = `#/${c.n}`;
        row.onclick = () => setMenu(false);
      }
      if (current && c.n === current.n) row.className = "active";
      box.append(row);
    }
    return box;
  }).filter(Boolean);
  $("nav").replaceChildren(...(boxes.length ? boxes
    : [el("div", { className: "empty", textContent: tr("Ничего не найдено", "Nothing found") })]));
}
$("search").oninput = () => { query = $("search").value; renderNav(navCurrent); };

/** The landing page: what the project is, progress by set, how a page is put together. */
function renderHome() {
  const total = manifest.challenges.length;
  $("home-crumb").textContent = "cryptopals.com · " + tr("решения и визуализации", "solutions and visualizations");
  $("home-title").textContent = tr("Cryptopals на восьми языках", "Cryptopals in eight languages");
  $("home-lead").textContent = tr(
    "Cryptopals — это набор из 66 практических заданий по взлому криптографии: от XOR и режимов AES до RSA, хешей и эллиптических кривых. Здесь каждое задание решено на Python, Go, Rust, TypeScript, Java, Kotlin, Elixir и Zig, а атака показана шаг за шагом.",
    "Cryptopals is a set of 66 hands-on exercises in breaking cryptography, from XOR and AES modes to RSA, hashes and elliptic curves. Here every challenge is solved in Python, Go, Rust, TypeScript, Java, Kotlin, Elixir and Zig, and the attack is shown step by step.");
  const stat = (value, label) => el("div", { className: "stat" }, el("b", { textContent: value }), el("span", { textContent: label }));
  $("home-stats").replaceChildren(
    stat(`${solvedList.length} / ${total}`, tr("челленджей решено", "challenges solved")),
    stat(manifest.languages.length, tr("языков программирования", "programming languages")),
    stat(solvedList.reduce((sum, c) => sum + Object.keys(c.runs).length, 0), tr("решений сверено с эталоном", "solutions checked against the reference")),
    stat(Object.keys(glossary.terms).length, tr("терминов в глоссарии", "glossary terms")));
  $("home-h-sets").textContent = tr("Наборы", "Sets");
  $("home-sets").replaceChildren(...manifest.sets.map((set) => {
    const all = manifest.challenges.filter((c) => c.set === set.n);
    const done = all.filter(isSolved);
    const row = el(done.length ? "a" : "div", { className: "setrow" },
      el("span", { className: "name" }, el("small", { textContent: `${tr("Набор", "Set")} ${set.n}` }), titleOf(set)),
      el("span", { className: "bar" }, el("i", {})),
      el("span", { className: "num", textContent: `${done.length} / ${all.length}` }));
    row.querySelector("i").style.width = `${(100 * done.length) / all.length}%`;
    if (done.length) row.href = `#/${done[0].n}`;
    return row;
  }));
  $("home-h-how").textContent = tr("Как устроена страница челленджа", "How a challenge page is organised");
  $("home-how").replaceChildren(...[
    tr("Челлендж — условие с cryptopals.com, в оригинале и в русском переводе.", "Challenge — the statement from cryptopals.com, in the original and in a Russian translation."),
    tr("Решение — подход и объяснение, почему выбран именно он и какие альтернативы отброшены.", "Solution — the approach and why it was chosen over the alternatives."),
    tr("Визуализация — данные настоящего запуска решения; у большинства атак есть пошаговый проигрыватель.", "Visualization — data from a real run of the solution; most attacks have a step player."),
    tr("Исходный код — решение на выбранном языке. Трассы всех языков сверяются между собой при каждой сборке.", "Source code — the solution in the language you pick. The traces of every language are compared on every build."),
    tr("Время на кнопке языка — только само решение: без запуска процесса, а для Java и Kotlin ещё и без разовой настройки AES в JDK и загрузки стандартной библиотеки Kotlin. Языки отсортированы от быстрого к медленному.",
      "The time on a language button covers the solution only: not process start-up and, for Java and Kotlin, not the one-off set-up of the JDK's AES or loading Kotlin's standard library. Languages are sorted from fastest to slowest."),
    tr("Глоссарий — понятия челленджа простым языком; в тексте они подчёркнуты пунктиром.", "Glossary — the challenge's concepts in plain language; in the text they have a dotted underline."),
  ].map((text) => el("li", { textContent: text })));
  $("home-links").replaceChildren(
    el("a", { href: `#/${solvedList[0]?.n ?? 1}`, textContent: tr("Начать с первого челленджа →", "Start with the first challenge →") }), " · ",
    el("a", { href: "#/glossary", textContent: tr("Глоссарий", "Glossary") }), " · ",
    el("a", { href: "https://github.com/ai-pavel/cryptopals", target: "_blank", rel: "noopener noreferrer", textContent: "GitHub" }), " · ",
    el("a", { href: "https://cryptopals.com", target: "_blank", rel: "noopener noreferrer", textContent: "cryptopals.com" }));
  scrollTo(0, 0);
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
      ...usedIn(id).map((c) => el("a", { href: `#/${c.n}`, textContent: c.n, title: titleOf(c) })));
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
  const onHome = !route;
  $("page-home").hidden = !onHome;
  $("page-glossary").hidden = !onGlossary;
  $("page-challenge").hidden = onGlossary || onHome;
  $("nav-glossary").classList.toggle("active", onGlossary);
  if (onGlossary || onHome) {
    renderNav(null);
    if (onHome) renderHome();
    else renderGlossaryPage(arg);
    return;
  }
  const { ch, lang } = parseHash();
  renderNav(ch);
  if (!ch) {
    $("title").textContent = tr("Трасс пока нет — запустите python3 build.py", "No traces yet — run python3 build.py");
    return;
  }
  const set = manifest.sets.find((s) => s.n === ch.set);
  $("crumb").textContent = `${tr("Набор", "Set")} ${set.n} · ${titleOf(set)} · ${tr("челлендж", "challenge")} ${ch.n}`;
  $("title").textContent = titleOf(ch);

  // Previous / next among the solved challenges.
  const at = solvedList.indexOf(ch);
  const pageLink = (c, cls, label) => (c
    ? el("a", { className: cls, href: `#/${c.n}` }, el("small", { textContent: label }), el("span", { textContent: `${c.n}. ${titleOf(c)}` }))
    : el("span", { className: "gap" }));
  $("pager").replaceChildren(
    pageLink(solvedList[at - 1], "prev", tr("← Предыдущий", "← Previous")),
    pageLink(solvedList[at + 1], "next", tr("Следующий →", "Next →")));

  // Fastest first; languages without a solution go last. Equal times keep the usual order.
  const time = (l) => ch.runs[l.id]?.elapsed_us ?? Infinity;
  const byTime = [...manifest.languages].sort((a, b) => time(a) - time(b));
  $("langs").replaceChildren(...byTime.map((l) => {
    const run = ch.runs[l.id];
    const b = el("button", { disabled: !run },
      el("span", { className: "lang-name" }, ...[langIcon(l.id), l.label].filter(Boolean)),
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

let lastPage = location.hash.split("/")[1] ?? "";
addEventListener("hashchange", () => {
  const [, page, arg] = location.hash.split("/");
  const moved = (page ?? "") !== lastPage;   // a new challenge or page, not just another language
  lastPage = page ?? "";
  if (moved) fileTab = 0;
  render().then(() => { if (moved && !(page === "glossary" && arg)) scrollTo(0, 0); });
});
render();
