#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Reject wildcard (0.0.0.0 / ::) server socket binds unless explicitly justified.

Usage:
  python3 -B tools/check-loopback-binds.py            # check all tracked files
  python3 -B tools/check-loopback-binds.py --staged   # check staged files (pre-commit)
"""

import pathlib
import re
import subprocess
import sys

SOURCE_EXTS = (".kt", ".java", ".rs")
EXEMPTION_MARKER = "wildcard-bind-ok:"

# Matches ServerSocket() or ServerSocket(port) or ServerSocket(port, backlog)
# without a 3rd bindAddress argument.
BARE_SERVER_SOCKET_RE = re.compile(r"\bServerSocket\s*\(([^()]*)\)")
WILDCARD_LITERAL_RE = re.compile(
    r"""(?:"0\.0\.0\.0(?::\d+)?"|"\[::\](?::\d+)?"|"::(?::\d+)?"|\bIpv4Addr::UNSPECIFIED\b|\bIpv6Addr::UNSPECIFIED\b)"""
)


def is_comment_line(stripped: str) -> bool:
    return (
        stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
        or stripped.startswith("*/")
    )


def has_exemption(lines: list[str], index: int) -> bool:
    if EXEMPTION_MARKER in lines[index]:
        return True
    if index > 0 and EXEMPTION_MARKER in lines[index - 1]:
        return True
    return False


def check_file(root: pathlib.Path, rel: str) -> list[str]:
    if not rel.endswith(SOURCE_EXTS) or rel.startswith("core/"):
        return []
    full = root / rel
    if not full.is_file():
        return []
    lines = full.read_text(encoding="utf-8").splitlines()
    errors: list[str] = []
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if is_comment_line(stripped) or has_exemption(lines, idx):
            continue
        for match in BARE_SERVER_SOCKET_RE.finditer(line):
            args = match.group(1).strip()
            arg_count = 0 if not args else args.count(",") + 1
            if arg_count < 3:
                errors.append(
                    f"{rel}:{idx + 1}: ServerSocket without explicit bindAddress "
                    f"(binds wildcard 0.0.0.0/::); pass InetAddress.getLoopbackAddress()"
                )
        if WILDCARD_LITERAL_RE.search(line):
            errors.append(
                f"{rel}:{idx + 1}: wildcard bind address (0.0.0.0 / :: / UNSPECIFIED) "
                f"is forbidden without '{EXEMPTION_MARKER} <reason>'"
            )
    return errors


def main() -> int:
    root = pathlib.Path(
        subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
    )
    if len(sys.argv) >= 2 and sys.argv[1] == "--staged":
        out = subprocess.check_output(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            text=True,
        )
    else:
        out = subprocess.check_output(["git", "ls-files"], text=True)
    paths = [line for line in out.splitlines() if line]
    failures: list[str] = []
    for rel in paths:
        failures.extend(check_file(root, rel))
    if failures:
        print("Wildcard server bind check failed:", file=sys.stderr)
        for err in failures:
            print(f"  {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
