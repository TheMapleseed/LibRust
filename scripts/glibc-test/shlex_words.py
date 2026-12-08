#!/usr/bin/env python3
"""Split stdin as POSIX shell words to stdout (one word per line). No eval.

glibc probe cflags embed make-time fragments such as
``-DSRCDIR_PATH=\"`cd .. ; pwd`\"``. The old harness expanded those via
``eval "set -- …"``. We still expand only balanced `` `…` `` / ``$(…)``
fragments by running the *inner* command with ``sh -c`` (trusted probe
text from our make), then shlex-split the result — never ``eval`` the
whole flag string as a shell script.
"""
from __future__ import annotations

import re
import shlex
import subprocess
import sys

_BACKTICK = re.compile(r"`([^`]*)`")
_DOLLAR_PAREN = re.compile(r"\$\(([^)]*)\)")


def _run_fragment(cmd: str) -> str:
    # Probe/make fragments are short path lookups (`cd …; pwd`), not general
    # scripting. Still refuse NULs.
    if "\0" in cmd:
        raise ValueError("command substitution contains NUL")
    out = subprocess.check_output(["sh", "-c", cmd], stderr=subprocess.DEVNULL)
    return out.decode("utf-8", errors="surrogateescape").strip("\n")


def expand_cmdsubst(text: str) -> str:
    def repl_bt(match: re.Match[str]) -> str:
        return _run_fragment(match.group(1))

    def repl_dp(match: re.Match[str]) -> str:
        return _run_fragment(match.group(1))

    # Expand backticks first (glibc's form), then $(…).
    text = _BACKTICK.sub(repl_bt, text)
    return _DOLLAR_PAREN.sub(repl_dp, text)


def main() -> int:
    raw = sys.stdin.read()
    try:
        text = expand_cmdsubst(raw)
        words = shlex.split(text, posix=True)
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(f"shlex_words: {exc}", file=sys.stderr)
        return 1
    for word in words:
        if "\0" in word or "\n" in word:
            print("shlex_words: word contains NUL or newline", file=sys.stderr)
            return 1
        print(word)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
