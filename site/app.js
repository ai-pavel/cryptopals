// Site shell: challenge navigation, language choice, loading the trace and the visualization.
import { getUi, setUi, tr } from "./i18n.js";
import { highlightLines } from "./highlight.js";

const $ = (id) => document.getElementById(id);
const pad = (n) => String(n).padStart(2, "0");
const fmtTime = (us) => (us < 1000 ? `${us} µs` : us < 1e6 ? `${(us / 1000).toFixed(1)} ms` : `${(us / 1e6).toFixed(2)} s`);

const manifest = await (await fetch("manifest.json")).json();
const sharedCache = {};
let fileTab = 0;

function savedLang() {
  try { return localStorage.getItem("lang"); } catch { return null; }
}

function parseHash() {
  const [, n, lang] = location.hash.split("/");
  const solved = manifest.challenges.filter((c) => Object.keys(c.runs).length);
  const ch = manifest.challenges.find((c) => c.n === Number(n) && Object.keys(c.runs).length) || solved[0];
  const want = lang || savedLang();
  return { ch, lang: ch && (ch.runs[want] ? want : Object.keys(ch.runs)[0]) };
}

function renderChrome() {
  document.documentElement.lang = getUi();
  document.title = tr("Cryptopals — решения и визуализации", "Cryptopals — solutions and visualizations");
  $("h-task").textContent = tr("Челлендж", "Challenge");
  $("h-sol").textContent = tr("Решение", "Solution");
  $("h-viz").textContent = tr("Визуализация", "Visualization");
  $("h-src").textContent = tr("Исходный код", "Source code");
  $("uilang").replaceChildren(...["en", "ru"].map((id) => {
    const b = document.createElement("button");
    b.textContent = id.toUpperCase();
    b.setAttribute("aria-pressed", id === getUi());
    b.onclick = () => { setUi(id); render(); };
    return b;
  }));
}

function renderNav(current) {
  const nav = $("nav");
  nav.replaceChildren();
  for (const set of manifest.sets) {
    const head = document.createElement("h3");
    head.textContent = `${tr("Набор", "Set")} ${set.n} · ${set.title}`;
    nav.append(head);
    for (const c of manifest.challenges.filter((x) => x.set === set.n)) {
      const solved = Object.keys(c.runs).length > 0;
      const el = document.createElement(solved ? "a" : "span");
      if (solved) el.href = `#/${c.n}`;
      else el.className = "todo";
      if (current && c.n === current.n) el.className = "active";
      el.innerHTML = `<span class="num">${c.n}</span><span></span>`;
      el.lastChild.textContent = c.title;
      nav.append(el);
    }
  }
}

function renderSource(files, lang) {
  fileTab = Math.min(fileTab, files.length - 1);
  $("files").replaceChildren(...files.map((f, i) => {
    const b = document.createElement("button");
    b.textContent = f.path.split("/").pop();
    b.title = f.path;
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
      const ta = document.createElement("textarea");
      ta.value = code;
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
  renderChrome();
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
    const b = document.createElement("button");
    b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", l.id === lang);
    b.disabled = !run;
    b.innerHTML = `<span></span><small></small>`;
    b.firstChild.textContent = l.label;
    b.lastChild.textContent = run
      ? `${fmtTime(run.elapsed_us)}${run.ok ? "" : ` · ${tr("ошибка", "error")}`}`
      : tr("нет решения", "no solution");
    b.onclick = () => {
      try { localStorage.setItem("lang", l.id); } catch { /* private mode */ }
      location.hash = `#/${ch.n}/${l.id}`;
    };
    return b;
  }));

  // Statement and solution write-up: Russian if a translation exists, otherwise English.
  // Statements are produced by fetch_challenges.py through a tag whitelist; write-ups are hand-written.
  const set_url = `https://cryptopals.com/sets/${ch.set}/challenges/${ch.n}${ch.set === 8 ? ".txt" : ""}`;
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
  $("origin").href = set_url;
  $("origin").textContent = tr("Оригинал на cryptopals.com", "Original at cryptopals.com");

  const trace = await (await fetch(`traces/${lang}/c${pad(ch.n)}.json`)).json();
  sharedCache[lang] ??= await (await fetch(`traces/${lang}/shared.json`)).json();

  const status = $("status");
  status.innerHTML = `<span class="${trace.ok ? "ok" : "bad"}"></span> · ${tr("ответ", "answer")}: <code></code>`;
  status.firstChild.textContent = trace.ok
    ? tr("✓ Ответ верный, трасса совпадает с эталоном", "✓ Correct answer, trace matches the reference")
    : `✗ ${trace.problems.join("; ")}`;
  const answer = JSON.stringify(trace.answer);
  status.lastChild.textContent = answer.length > 90 ? answer.slice(0, 90) + "…" : answer;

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
