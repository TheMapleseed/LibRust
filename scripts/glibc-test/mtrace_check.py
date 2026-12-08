#!/usr/bin/env python3
"""Minimal glibc-compatible mtrace log checker (malloc/mtrace.pl semantics).

Reads a purelibc/glibc mtrace log and prints ``No memory leaks.`` when every
``+``/``>`` allocation is matched by a ``-``/``<``, else lists live blocks and
exits 1. Empty / Start-End-only logs are clean (no recorded allocations).
"""
from __future__ import annotations

import sys


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} TRACEFILE", file=sys.stderr)
        return 2
    path = sys.argv[1]
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError as exc:
        print(f"{path}: {exc}", file=sys.stderr)
        return 1

    live: dict[str, str] = {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("=") or line.startswith("@"):
            continue
        parts = line.split()
        if not parts:
            continue
        op = parts[0]
        if op == "+" and len(parts) >= 2:
            live[parts[1]] = line
        elif op == "-" and len(parts) >= 2:
            live.pop(parts[1], None)
        elif op == ">" and len(parts) >= 2:
            live[parts[1]] = line
        elif op == "<" and len(parts) >= 2:
            live.pop(parts[1], None)
        elif op == "!" and len(parts) >= 2:
            live[parts[1]] = line

    if not live:
        print("No memory leaks.")
        return 0
    for addr, rec in sorted(live.items()):
        print(f"Memory not freed: {rec}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
