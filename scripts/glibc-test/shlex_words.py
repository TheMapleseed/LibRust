#!/usr/bin/env python3
"""Split stdin as POSIX shell words to stdout (one word per line). No eval / sh -c.

glibc probe cflags/ldlink embed make-time fragments such as
``-DSRCDIR_PATH=\"`cd .. ; pwd`\"`` and
`` `gcc --print-file-name=crtbeginS.o` ``. Those are expanded with an
allowlisted resolver — never by spawning a shell.
"""
from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys

_BACKTICK = re.compile(r"`([^`]*)`")
_DOLLAR_PAREN = re.compile(r"\$\(([^)]*)\)")
# Allowlisted fragments only (inventory from focused + support probes).
_CD_PWD = re.compile(
    r"^cd\s+(\S+)\s*;\s*pwd\s*$",
)
_PWD_ONLY = re.compile(r"^pwd\s*$")
# Path tokens: no shell metacharacters.
_SAFE_PATH = re.compile(r"^[A-Za-z0-9._/+\-]+$")
_PRINT_FILE = re.compile(r"^--?print-file-name=(.+)$")
# Compilers glibc's Makeconfig uses with --print-file-name for CRT objects.
_COMPILER_BASENAMES = frozenset(
    {
        "cc",
        "c99",
        "c11",
        "c17",
        "c23",
        "gcc",
        "g++",
        "clang",
        "clang++",
    }
)
# CRT / libgcc names referenced by glibc Makeconfig +prector* / +postctor*.
_PRINT_FILE_NAMES = frozenset(
    {
        "crtbegin.o",
        "crtbeginS.o",
        "crtbeginT.o",
        "crtend.o",
        "crtendS.o",
    }
)
# Middle flags that may appear between $(CC) and --print-file-name (sysdep-LDFLAGS).
_SAFE_MIDDLE_FLAG = re.compile(
    r"^(-([WlBm][A-Za-z0-9@._,/=+\-]*)|--[A-Za-z0-9][A-Za-z0-9\-]*(=[A-Za-z0-9._/+\-]*)?)$"
)
_DENY_MIDDLE = re.compile(
    r"^(-fplugin|-specs|-wrapper|-load|@|-fmodules-cache-path=|"
    r"-fmodule-map-file=|-fmodule-file=|-fprebuilt-module-path=)"
)
_TRUSTED_BIN_PREFIXES = (
    "/usr/bin/",
    "/usr/local/bin/",
    "/bin/",
)


def _resolve_cd_pwd(path: str) -> str:
    if not _SAFE_PATH.match(path):
        raise ValueError(f"disallowed path in cd…pwd fragment: {path!r}")
    # Collapse duplicate slashes (glibc writes `support//..`).
    while "//" in path:
        path = path.replace("//", "/")
    target = os.path.realpath(os.path.join(os.getcwd(), path))
    if not os.path.isdir(target):
        raise ValueError(f"cd…pwd target is not a directory: {target}")
    return target


def _compiler_basename_ok(base: str) -> bool:
    """Accept gcc, gcc-12, aarch64-linux-gnu-gcc, x86_64-linux-gnu-g++-13, …"""
    if base in _COMPILER_BASENAMES:
        return True
    parts = base.split("-")
    for i, part in enumerate(parts):
        if part not in _COMPILER_BASENAMES:
            continue
        rest = parts[i + 1 :]
        if not rest:
            return True
        if len(rest) == 1 and rest[0].isdigit():
            return True
    return False


def _resolve_compiler(token: str) -> str:
    if "/" in token:
        if not _SAFE_PATH.match(token):
            raise ValueError(f"disallowed compiler path: {token!r}")
        if not _compiler_basename_ok(os.path.basename(token)):
            raise ValueError(f"disallowed compiler basename: {token!r}")
        resolved = os.path.realpath(token)
        if not any(resolved.startswith(p) for p in _TRUSTED_BIN_PREFIXES):
            raise ValueError(f"compiler path not under trusted bindir: {resolved}")
        base = os.path.basename(resolved)
    else:
        if not _compiler_basename_ok(token):
            raise ValueError(f"disallowed compiler basename: {token!r}")
        found = shutil.which(token)
        if found is None:
            raise ValueError(f"compiler not found on PATH: {token!r}")
        resolved = os.path.realpath(found)
        if not any(resolved.startswith(p) for p in _TRUSTED_BIN_PREFIXES):
            raise ValueError(f"compiler resolves outside trusted bindir: {resolved}")
        base = os.path.basename(resolved)
    if not _compiler_basename_ok(base):
        raise ValueError(f"resolved compiler basename not allowlisted: {base!r}")
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        raise ValueError(f"compiler is not an executable file: {resolved}")
    return resolved


def _resolve_print_file_name(body: str) -> str:
    """Resolve ``cc [safe-flags] --print-file-name=CRT`` via argv, never a shell."""
    try:
        argv = shlex.split(body, posix=True)
    except ValueError as exc:
        raise ValueError(f"cannot parse print-file-name fragment: {exc}") from exc
    if len(argv) < 2:
        raise ValueError(f"print-file-name fragment too short: {body!r}")

    compiler = _resolve_compiler(argv[0])
    print_name: str | None = None
    middle: list[str] = []
    for arg in argv[1:]:
        m = _PRINT_FILE.match(arg)
        if m:
            if print_name is not None:
                raise ValueError("multiple --print-file-name options")
            name = m.group(1)
            if name not in _PRINT_FILE_NAMES:
                raise ValueError(f"print-file-name target not allowlisted: {name!r}")
            print_name = name
            continue
        if (
            "@" in arg
            or _DENY_MIDDLE.match(arg)
            or not _SAFE_MIDDLE_FLAG.match(arg)
        ):
            raise ValueError(f"disallowed flag in print-file-name fragment: {arg!r}")
        middle.append(arg)
    if print_name is None:
        raise ValueError(f"missing --print-file-name in fragment: {body!r}")

    cmd = [compiler, *middle, f"--print-file-name={print_name}"]
    try:
        completed = subprocess.run(
            cmd,
            check=False,
            shell=False,
            capture_output=True,
            text=True,
            timeout=30,
            env={"PATH": "/usr/bin:/bin:/usr/local/bin"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"print-file-name invocation failed: {exc}") from exc
    if completed.returncode != 0:
        raise ValueError(
            f"print-file-name exited {completed.returncode}: {completed.stderr.strip()!r}"
        )
    out = completed.stdout.strip()
    if not out or "\n" in out or "\0" in out or not _SAFE_PATH.match(out):
        raise ValueError(f"print-file-name returned unsafe path: {out!r}")
    return out


def expand_allowlisted_fragment(cmd: str) -> str:
    """Expand one `` `…` `` / ``$(…)`` body without a shell."""
    if "\0" in cmd:
        raise ValueError("command substitution contains NUL")
    body = " ".join(cmd.split())  # normalize whitespace
    if _PWD_ONLY.match(body):
        return os.getcwd()
    m = _CD_PWD.match(body)
    if m:
        return _resolve_cd_pwd(m.group(1))
    # ``gcc --print-file-name=crtbeginS.o`` (and CRT siblings from Makeconfig).
    if "--print-file-name=" in body or "-print-file-name=" in body:
        return _resolve_print_file_name(body)
    raise ValueError(f"unsupported command substitution (not allowlisted): {cmd!r}")


def expand_cmdsubst(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        return expand_allowlisted_fragment(match.group(1))

    text = _BACKTICK.sub(repl, text)
    return _DOLLAR_PAREN.sub(repl, text)


def main() -> int:
    raw = sys.stdin.read()
    try:
        text = expand_cmdsubst(raw)
        words = shlex.split(text, posix=True)
    except ValueError as exc:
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
