# 🔐 Cryptopals in eight languages, visualized

<p align="center">
  <img src="assets/social-preview.png" alt="Cryptopals" width="800">
</p>

Solutions to the [cryptopals crypto challenges](https://cryptopals.com) in **Python, Go, Rust,
TypeScript, Java, Kotlin, Elixir and Zig**, with a static site that shows, for every challenge: the statement, why the
solution is built the way it is, an interactive visualization of the attack, and the source code
in the language you pick.

Every solution prints a JSON trace when it runs. The site renders the visualization from that
trace, so one visualization serves every language.

**Progress:** 59 of 66 challenges — sets 1–6 in full, set 7 without challenge 56, and challenges 57, 58, 59 and 61 of set 8. Most visualizations from set 2 onwards include a step player.

## Run it

```sh
python3 build.py                               # build and run everything, refresh site/
python3 build.py --lang go --only 3 6          # a subset
python3 fetch_challenges.py --set 1            # download statements from cryptopals.com
make serve                                     # serve the site at http://localhost:8000
```

Requirements: Python 3.10+, Go, Rust (cargo), Node.js 24+ (runs `.ts` directly), JDK 17+, Kotlin 2.4,
Elixir 1.20 (OTP 29), Zig 0.17.

## Layout

| Path | Contents |
|---|---|
| `challenges.json` | Titles of all 66 challenges and the expected answers |
| `data/` | Input files from cryptopals.com |
| `solutions/<lang>/` | Solutions: one file per challenge plus a shared library |
| `build.py` | Builds, runs, cross-checks and packs traces for the site |
| `fetch_challenges.py` | Downloads statements into `site/challenges/cNN.en.html` |
| `site/` | The static site |
| `site/challenges/` | Statements (`.en.html` fetched, `.ru.html` translated by hand) |
| `site/solutions/` | "Why this solution" write-ups in English and Russian |
| `site/glossary.json` | Plain-language glossary (EN/RU) and which terms each challenge uses |
| `site/viz/cNN.js` | Visualization of challenge NN |

## Trace contract

Each language's program takes a challenge number, runs from the repository root and prints:

```json
{"challenge": 3, "language": "go", "answer": "...", "elapsed_us": 60, "data": {}}
```

- `answer` is checked against `expected` in `challenges.json`.
- `data` feeds the visualization. Python is the reference: every other language must produce
  exactly the same `data`, so all arithmetic is integer and tie-breaking rules are identical.
- `elapsed_us` is the time of the solve call only, in whole microseconds (so a run under 1 µs is 0),
  without process start-up. For the JVM languages, the one-off set-up of the JDK's AES framework
  also happens before the timer starts, and Kotlin runs with a class-data-sharing archive so that
  loading its standard library is not counted either.

## Adding a challenge or a language

1. Write `solutions/python/cNN.py` with `solve() -> (answer, data)`.
2. Port it to the other languages until `python3 build.py` prints `ok` for all of them.
3. Write `site/viz/cNN.js` exporting `render(el, data)`; wrap every text in `tr(ru, en)`.
4. Write the "why this solution" notes: `site/solutions/cNN.en.html` and `cNN.ru.html`.
5. Add the concepts it uses to `site/glossary.json`.
6. Fetch the statement (`fetch_challenges.py N`) and add `site/challenges/cNN.ru.html`.
7. A new language is one entry in `LANGS` in `build.py` plus a program that honours the contract.

## Deployment

`.github/workflows/pages.yml` runs on each push to `main`. One job per language builds and runs that
language's solutions in parallel and checks the expected answers; a final job gathers all traces,
compares every language with the Python reference (`python3 build.py --verify`) and publishes `site/`
to GitHub Pages. Pull requests get the same checks without the deployment.

## Credits

The challenges and their statements are by the authors of [cryptopals.com](https://cryptopals.com).
Language logos come from [Simple Icons](https://simpleicons.org) and remain the trademarks of their
owners; the Rust and Zig marks are licensed CC BY-SA 4.0, the OpenJDK mark (used for Java) BSD-3-Clause.
