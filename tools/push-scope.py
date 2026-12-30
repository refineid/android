#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Classify changed files for smart scoped verification in refineid/android.

Reads git pre-push update lines on stdin (or `--staged` for pre-commit),
and prints key=value lines describing which lanes are needed:
  LANE=meta|rust|kotlin|full
  CRATES=<comma-separated native crate dirs>
  DSS=0|1
  PY_SCRIPTS=0|1
  SHELL=0|1
"""

import subprocess
import sys

ALL_CRATES = [
    "native/refineid-android-core",
    "native/refineid-rapp-android",
    "native/refineid-doc-sign-android",
]

META_PREFIXES = (
    "git/hook/",
    "tools/",
    "Scripts/",
    ".github/",
    "doc/",
    "Documentation/",
    "config/",
)
META_FILES = {
    "AGENTS.md",
    "README.md",
    "SECURITY.md",
    "LICENSE",
    ".gitignore",
    ".gitmodules",
    ".gitattributes",
}


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True, stderr=subprocess.DEVNULL)


def is_zero(oid: str) -> bool:
    return bool(oid) and set(oid) == {"0"}


def collect_staged() -> list[str]:
    out = git("diff", "--cached", "--name-only")
    return [line for line in out.splitlines() if line]


def collect_push(remote: str, updates: str) -> list[str] | None:
    files: set[str] = set()
    lines = [line.strip() for line in updates.splitlines() if line.strip()]
    if not lines:
        return None
    for line in lines:
        parts = line.split()
        if len(parts) != 4:
            return None
        _local_ref, local_sha, _remote_ref, remote_sha = parts
        if is_zero(local_sha):
            continue
        if is_zero(remote_sha):
            try:
                base = git("merge-base", local_sha, f"refs/remotes/{remote}/main").strip()
            except subprocess.CalledProcessError:
                return None
        else:
            base = remote_sha
        try:
            diff = git("diff", "--name-only", f"{base}..{local_sha}")
        except subprocess.CalledProcessError:
            return None
        files.update(p for p in diff.splitlines() if p)
    return sorted(files)


def classify(paths: list[str] | None) -> tuple[str, list[str], bool, bool, bool]:
    if paths is None or not paths:
        return ("full", list(ALL_CRATES), True, True, True)

    crates: set[str] = set()
    needs_full = False
    needs_dss = False
    needs_py_scripts = False
    needs_shell = False
    has_kotlin = False
    has_rust = False

    for path in paths:
        if path.endswith(".sh") or path.startswith("git/hook/"):
            needs_shell = True
        if path.startswith(("Scripts/", "tools/", "git/hook/")):
            needs_py_scripts = True
        if path.startswith("config/detekt/") or path in {
            "tools/check-numbers.py", "tools/push-scope.py",
            "tools/verify-commit.sh", "tools/verify-push.sh",
        }:
            needs_full = True
            needs_py_scripts = True
            continue

        # Changes to the generated policy and native bindings need their Kotlin consumers tested.
        if path in {
            "native/refineid-doc-sign-android/src/lib.rs",
            "native/refineid-android-core/examples/pin_retry_policy.rs",
            "native/refineid-android-core/src/pin_status.rs",
            "native/refineid-android-core/src/card_management.rs",
            "native/refineid-android-core/src/portrait.rs",
            "native/refineid-android-core/src/travel.rs",
        }:
            needs_full = True
        if path == "core":
            crates.update(ALL_CRATES)
            needs_full = True
            needs_dss = True
            continue
        matched_crate = None
        for crate in ALL_CRATES:
            if path == crate or path.startswith(crate + "/"):
                matched_crate = crate
                break
        if matched_crate is not None:
            crates.add(matched_crate)
            has_rust = True
            if matched_crate == "native/refineid-doc-sign-android":
                needs_dss = True
            continue
        if path.startswith("app/src/"):
            has_kotlin = True
            if path.startswith("app/src/main/java/fi/refineid/android/docsign/"):
                needs_dss = True
            continue
        if path in META_FILES or path.startswith(META_PREFIXES):
            if path == "tools/dss-gate.sh":
                needs_dss = True
            continue
        # Gradle build files, version catalogs, toolchains, etc.
        needs_full = True

    if needs_full or (has_kotlin and has_rust):
        return ("full", list(ALL_CRATES), needs_dss, needs_py_scripts, needs_shell)
    if has_kotlin:
        return ("kotlin", [], needs_dss, needs_py_scripts, needs_shell)
    if has_rust:
        return ("rust", sorted(crates), needs_dss, needs_py_scripts, needs_shell)
    return ("meta", [], needs_dss, needs_py_scripts, needs_shell)


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--staged":
        paths: list[str] | None = collect_staged()
    else:
        remote = sys.argv[1] if len(sys.argv) >= 2 else "origin"
        paths = collect_push(remote, sys.stdin.read())
    lane, crates, dss, py_scripts, shell = classify(paths)
    print(f"LANE={lane}")
    print(f"CRATES={','.join(crates)}")
    print(f"DSS={1 if dss else 0}")
    print(f"PY_SCRIPTS={1 if py_scripts else 0}")
    print(f"SHELL={1 if shell else 0}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
