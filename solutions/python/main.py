"""Runs one challenge: python3 solutions/python/main.py <number>.

Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
"""
import importlib
import json
import sys
import time


def main() -> None:
    n = int(sys.argv[1])
    mod = importlib.import_module(f"c{n:02d}")
    start = time.perf_counter_ns()
    answer, data = mod.solve()
    elapsed_us = (time.perf_counter_ns() - start) // 1000
    json.dump(
        {"challenge": n, "language": "python", "answer": answer,
         "elapsed_us": elapsed_us, "data": data},
        sys.stdout,
    )


if __name__ == "__main__":
    main()
