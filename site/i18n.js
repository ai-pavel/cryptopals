// Interface language: EN / RU. tr(ru, en) returns the string in the current language.
let ui = "en";
try {
  ui = localStorage.getItem("ui") === "ru" ? "ru" : "en";
} catch { /* storage unavailable — stay with English */ }

export const getUi = () => ui;
export function setUi(next) {
  ui = next;
  try { localStorage.setItem("ui", next); } catch { /* private mode */ }
}
export const tr = (ru, en) => (ui === "ru" ? ru : en);
