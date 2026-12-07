#!/usr/bin/env python3
"""Builds the solutions in every language, runs them and packs the traces for the site.

    python3 build.py                 # every language, every challenge
    python3 build.py --lang go rust  # selected languages only
    python3 build.py --only 3 6      # selected challenges only
    python3 build.py --verify        # re-check the traces on disk, rebuild the manifest

Output: site/traces/<lang>/cNN.json and site/manifest.json.
Python is the reference: the data field of every other language must match it exactly.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SITE = ROOT / "site"

# source is the path template of a challenge file; shared lists common files the site shows next to it.
LANGS = {
    "python": {
        "label": "Python",
        "source": "solutions/python/c{n:02d}.py",
        "shared": ["solutions/python/lib.py", "solutions/python/aes.py", "solutions/python/mt.py",
                   "solutions/python/hashes.py", "solutions/python/timing.py",
                   "solutions/python/bigmath.py", "solutions/python/dh.py", "solutions/python/srp.py",
                   "solutions/python/dsa.py", "solutions/python/bb98.py",
                   "solutions/python/mdhash.py", "solutions/python/deflate.py",
                   "solutions/python/subgroup.py", "solutions/python/ec.py"],
        "build": None,
        "run": ["python3", "solutions/python/main.py"],
    },
    "go": {
        "label": "Go",
        "source": "solutions/go/c{n:02d}.go",
        "shared": ["solutions/go/lib.go", "solutions/go/mt.go", "solutions/go/hashes.go", "solutions/go/timing.go",
                   "solutions/go/bigmath.go", "solutions/go/dh.go", "solutions/go/srp.go",
                   "solutions/go/dsa.go", "solutions/go/bb98.go",
                   "solutions/go/mdhash.go", "solutions/go/deflate.go",
                   "solutions/go/subgroup.go", "solutions/go/ec.go"],
        "build": ["go", "build", "-C", "solutions/go", "-o", "../../.build/go/cryptopals", "."],
        "run": [".build/go/cryptopals"],
    },
    "rust": {
        "label": "Rust",
        "source": "solutions/rust/src/c{n:02d}.rs",
        "shared": ["solutions/rust/src/lib.rs"],
        "build": ["cargo", "build", "--release", "--quiet",
                  "--manifest-path", "solutions/rust/Cargo.toml"],
        "run": ["solutions/rust/target/release/cryptopals"],
    },
    "ts": {
        "label": "TypeScript",
        "source": "solutions/ts/c{n:02d}.ts",
        "shared": ["solutions/ts/lib.ts"],
        "build": None,
        "run": ["node", "solutions/ts/main.ts"],
    },
    "java": {
        "label": "Java",
        "source": "solutions/java/C{n:02d}.java",
        "shared": ["solutions/java/Lib.java", "solutions/java/Hashes.java", "solutions/java/Timing.java",
                   "solutions/java/BigMath.java", "solutions/java/Dh.java", "solutions/java/Srp.java",
                   "solutions/java/Dsa.java", "solutions/java/Bb98.java",
                   "solutions/java/MdHash.java", "solutions/java/Deflate.java",
                   "solutions/java/Subgroup.java", "solutions/java/Ec.java"],
        "build": ["sh", "-c", "javac -d .build/java solutions/java/*.java"],
        "run": ["java", "-cp", ".build/java", "Main"],
    },
    "kotlin": {
        "label": "Kotlin",
        "source": "solutions/kotlin/C{n:02d}.kt",
        "shared": ["solutions/kotlin/Lib.kt", "solutions/kotlin/Hashes.kt", "solutions/kotlin/Timing.kt",
                   "solutions/kotlin/BigMath.kt", "solutions/kotlin/Dh.kt", "solutions/kotlin/Srp.kt",
                   "solutions/kotlin/Dsa.kt", "solutions/kotlin/Bb98.kt", "solutions/kotlin/MdHash.kt",
                   "solutions/kotlin/Deflate.kt", "solutions/kotlin/Subgroup.kt", "solutions/kotlin/Ec.kt"],
        # After compiling, one training run solves a few representative challenges and stores the
        # classes it loaded (mostly the Kotlin standard library) in a class-data-sharing archive.
        # Without it every run spends ~9 ms loading and verifying the standard library.
        # -Xlog:disable keeps JVM warnings (e.g. a stale archive) out of the JSON on stdout.
        "build": ["sh", "-c", "kotlinc solutions/kotlin/*.kt -include-runtime -nowarn "
                              "-d .build/kotlin/cryptopals.jar 2>&1 && "
                              "java -XX:ArchiveClassesAtExit=.build/kotlin/classes.jsa -Xlog:disable "
                              "-cp .build/kotlin/cryptopals.jar MainKt 2 7 12 19 29 33 43 51 55 59 2>&1"],
        "run": ["java", "-XX:SharedArchiveFile=.build/kotlin/classes.jsa", "-Xshare:auto", "-Xlog:disable",
                "-cp", ".build/kotlin/cryptopals.jar", "MainKt"],
    },
    "elixir": {
        "label": "Elixir",
        "source": "solutions/elixir/c{n:02d}.ex",
        "shared": ["solutions/elixir/lib.ex", "solutions/elixir/mt.ex", "solutions/elixir/hashes.ex", "solutions/elixir/timing.ex",
                   "solutions/elixir/bigmath.ex", "solutions/elixir/dh.ex", "solutions/elixir/srp.ex",
                   "solutions/elixir/dsa.ex", "solutions/elixir/bb98.ex", "solutions/elixir/mdhash.ex",
                   "solutions/elixir/deflate.ex", "solutions/elixir/subgroup.ex", "solutions/elixir/ec.ex"],
        "build": ["sh", "-c", "elixirc --ignore-module-conflict -o .build/elixir solutions/elixir/*.ex"],
        "run": ["elixir", "-pa", ".build/elixir", "-e", "Main.main(System.argv())"],
    },
    "zig": {
        "label": "Zig",
        "source": "solutions/zig/src/c{n:02d}.zig",
        "shared": ["solutions/zig/src/lib.zig", "solutions/zig/src/json.zig", "solutions/zig/src/hashes.zig", "solutions/zig/src/timing.zig",
                   "solutions/zig/src/bigmath.zig", "solutions/zig/src/dh.zig", "solutions/zig/src/srp.zig",
                   "solutions/zig/src/dsa.zig", "solutions/zig/src/bb98.zig", "solutions/zig/src/mdhash.zig",
                   "solutions/zig/src/deflate.zig", "solutions/zig/src/subgroup.zig", "solutions/zig/src/ec.zig"],
        "build": ["sh", "-c", "zig build-exe solutions/zig/src/main.zig -O ReleaseFast "
                              "-femit-bin=.build/zig/cryptopals --cache-dir .build/zig/cache"],
        "run": [".build/zig/cryptopals"],
    },
}


def run_challenge(lang: str, cfg: dict, n: int) -> dict:
    proc = subprocess.run(cfg["run"] + [str(n)], cwd=ROOT, capture_output=True,
                          text=True, timeout=600)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip()[-2000:] or f"exit code {proc.returncode}")
    trace = json.loads(proc.stdout)
    if trace.get("challenge") != n or trace.get("language") != lang:
        raise RuntimeError("trace is for a different challenge or language")
    return trace


def check(lang: str, c: dict, trace: dict) -> list[str]:
    """What is wrong with a trace: a wrong answer, or data that differs from the Python reference."""
    problems = []
    if "expected" in c and trace["answer"] != c["expected"]:
        problems.append("answer differs from the expected one")
    ref = SITE / "traces" / "python" / f"c{c['n']:02d}.json"
    if lang != "python" and ref.exists():
        if json.loads(ref.read_text())["data"] != trace["data"]:
            problems.append("data differs from the Python reference")
    return problems


def verify(meta: dict) -> int:
    """Re-checks every trace on disk against the expected answers and the Python reference.

    CI runs each language in its own job, where the Python traces are not available, and then
    calls this once all traces are together.
    """
    failures = 0
    for lang in LANGS:
        for c in meta["challenges"]:
            p = SITE / "traces" / lang / f"c{c['n']:02d}.json"
            if not p.exists():
                continue
            trace = json.loads(p.read_text())
            problems = check(lang, c, trace)
            if problems != trace.get("problems"):
                trace.update(ok=not problems, problems=problems)
                p.write_text(json.dumps(trace, ensure_ascii=False))
            if problems:
                print(f"[{lang}] c{c['n']:02d} PROBLEM: " + "; ".join(problems))
                failures += 1
    return failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lang", nargs="*", default=list(LANGS))
    ap.add_argument("--only", nargs="*", type=int)
    ap.add_argument("--verify", action="store_true",
                    help="do not build or run anything: re-check the traces on disk and rebuild the manifest")
    args = ap.parse_args()

    meta = json.loads((ROOT / "challenges.json").read_text())
    failures = verify(meta) if args.verify else 0

    for lang in ([] if args.verify else args.lang):
        cfg = LANGS[lang]
        todo = [c for c in meta["challenges"]
                if (ROOT / cfg["source"].format(n=c["n"])).exists()
                and (not args.only or c["n"] in args.only)]
        if not todo:
            continue
        if cfg["build"]:
            (ROOT / ".build" / lang).mkdir(parents=True, exist_ok=True)
            built = subprocess.run(cfg["build"], cwd=ROOT, capture_output=True, text=True)
            if built.returncode != 0:
                print(f"[{lang}] build failed:\n{(built.stdout + built.stderr)[-3000:]}")
                failures += len(todo)
                continue
        out_dir = SITE / "traces" / lang
        out_dir.mkdir(parents=True, exist_ok=True)
        for c in todo:
            n = c["n"]
            name = f"c{n:02d}"
            src = cfg["source"].format(n=n)
            try:
                trace = run_challenge(lang, cfg, n)
            except Exception as e:  # noqa: BLE001 — report any cause
                print(f"[{lang}] {name} ERROR: {e}")
                failures += 1
                continue
            problems = check(lang, c, trace)
            trace.update(
                ok=not problems,
                problems=problems,
                source_path=src,
                source=(ROOT / src).read_text(),
            )
            (out_dir / f"{name}.json").write_text(json.dumps(trace, ensure_ascii=False))
            status = "ok" if not problems else "PROBLEM: " + "; ".join(problems)
            print(f"[{lang}] {name} {trace['elapsed_us'] / 1000:9.2f} ms  {status}")
            failures += bool(problems)

    # The manifest is built from every trace on disk, not only from this run.
    manifest = {"sets": meta["sets"], "languages": [], "challenges": []}
    for lang, cfg in LANGS.items():
        if (SITE / "traces" / lang).exists():
            shared = [{"path": p, "source": (ROOT / p).read_text()}
                      for p in cfg["shared"] if (ROOT / p).exists()]
            (SITE / "traces" / lang / "shared.json").write_text(
                json.dumps(shared, ensure_ascii=False))
            manifest["languages"].append({"id": lang, "label": cfg["label"]})
    for c in meta["challenges"]:
        runs = {}
        for lang in LANGS:
            p = SITE / "traces" / lang / f"c{c['n']:02d}.json"
            if p.exists():
                t = json.loads(p.read_text())
                runs[lang] = {"ok": t["ok"], "elapsed_us": t["elapsed_us"]}
        manifest["challenges"].append(
            {"n": c["n"], "set": c["set"], "title": c["title"], "title_ru": c["title_ru"], "runs": runs})
    (SITE / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False))

    print(f"\nproblems: {failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
