#!/usr/bin/env python3
"""Downloads challenge statements from cryptopals.com into site/challenges/cNN.en.html.

    python3 fetch_challenges.py 1 2 3     # selected challenges
    python3 fetch_challenges.py --set 2   # a whole set

The page is third-party content, so its HTML goes through a tag whitelist:
only paragraphs, lists, definition lists, code, emphasis and links reach the site.
"""
import argparse
import html
import json
import re
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "site" / "challenges"
BASE = "https://cryptopals.com"
KEEP = {"p", "pre", "code", "ol", "ul", "li", "dl", "dt", "dd", "b", "i", "em", "strong", "br", "a", "blockquote"}
VOID = {"br"}


class Cleaner(HTMLParser):
    """Keeps the content of the col-md-10 block, except the challenge heading."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.depth = 0        # div depth inside the wanted block; 0 means outside
        self.skip = 0         # inside style/script
        self.stack: list[str] = []   # what was emitted for each open div/h3
        self.first_h3 = True

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = a.get("class") or ""
        if self.depth == 0:
            if tag == "div" and "col-md-10" in cls:
                self.depth = 1
            return
        if tag in ("style", "script"):
            self.skip += 1
        elif tag == "div":
            self.depth += 1
            if "panel " in cls + " " and "panel-" in cls and "heading" not in cls and "body" not in cls:
                out, opening = "aside", '<aside class="note">'
            elif "col-md-2" in cls:      # a two-column row: who speaks ...
                out, opening = "dt", "<dt>"
            elif "col-md-8" in cls:      # ... and what they send
                out, opening = "dd", "<dd>"
            else:
                out, opening = "", ""
            self.stack.append(out)
            if out:
                self.out.append(opening)
        elif tag == "h3":
            out = "" if self.first_h3 else "h4"
            self.first_h3 = False
            self.stack.append(out)
            if out:
                self.out.append("<h4>")
            else:
                self.skip += 1
        elif tag in KEEP and not self.skip:
            if tag == "a":
                href = a.get("href") or ""
                if href.startswith("/"):
                    href = BASE + href
                if not href.startswith(("https://", "http://")):
                    href = BASE
                self.out.append(f'<a href="{html.escape(href, quote=True)}" target="_blank" rel="noopener noreferrer">')
            else:
                self.out.append(f"<{tag}>")

    def handle_endtag(self, tag):
        if self.depth == 0:
            return
        if tag in ("style", "script"):
            self.skip -= 1
        elif tag == "div":
            self.depth -= 1
            out = self.stack.pop() if self.depth and self.stack else ""
            if out:
                self.out.append(f"</{out}>")
        elif tag == "h3":
            out = self.stack.pop() if self.stack else ""
            if out:
                self.out.append("</h4>")
            else:
                self.skip -= 1
        elif tag in KEEP and tag not in VOID and not self.skip:
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if self.depth and not self.skip:
            self.out.append(html.escape(data, quote=False))


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "cryptopals-fetch"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("numbers", nargs="*", type=int)
    ap.add_argument("--set", type=int)
    args = ap.parse_args()
    meta = json.loads((ROOT / "challenges.json").read_text())
    OUT.mkdir(parents=True, exist_ok=True)
    for c in meta["challenges"]:
        if c["n"] not in args.numbers and c["set"] != args.set:
            continue
        url = f"{BASE}/sets/{c['set']}/challenges/{c['n']}"
        if c["set"] == 8:  # set 8 is served as plain text
            body = f"<pre>{html.escape(fetch(url + '.txt'), quote=False)}</pre>"
        else:
            cleaner = Cleaner()
            cleaner.feed(fetch(url))
            body = re.sub(r"<dt>\s*</dt>", "", "".join(cleaner.out)).strip()
        (OUT / f"c{c['n']:02d}.en.html").write_text(body + "\n")
        print(f"c{c['n']:02d}  {len(body):6d} bytes  {url}")


if __name__ == "__main__":
    main()
