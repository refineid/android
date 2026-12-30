#!/usr/bin/env python3
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
"""Check the staged tree or outgoing Git trees before running the build gates."""

from io import BytesIO
from pathlib import Path
import os
import re
import subprocess
import sys
import tarfile
import tempfile


def git(*args):
    return subprocess.check_output(["git", *args])


def core_git(*args):
    # A commit hook inherits the superproject's index, including partial commits.
    local = set(git("rev-parse", "--local-env-vars").decode().splitlines())
    env = {k: v for k, v in os.environ.items() if k not in local}
    return subprocess.check_output(["git", "-C", "core", *args], env=env)


def snapshots():
    if sys.argv[1:] == ["--staged"]:
        return {git("write-tree").strip().decode()}
    if sys.argv[1:] != ["--push"]:
        raise SystemExit("expected --staged or --push")
    revisions = set()
    for line in sys.stdin:
        _, revision, _, _ = line.split()
        if revision.strip("0"):
            revisions.add(revision)
    return revisions or {"HEAD"}


def stored_sources(tree, root):
    entries = git("ls-tree", "-rz", tree, "--", "native", "app/src", "core",
                  "build.gradle.kts", "app/build.gradle.kts", "settings.gradle.kts",
                  "config/detekt").split(b"\0")
    files = {}
    core_found = False
    for entry in filter(None, entries):
        metadata, raw_path = entry.split(b"\t", 1)
        mode, _, oid = metadata.split()
        path = Path(os.fsdecode(raw_path))
        if path == Path("core"):
            if mode != b"160000":
                raise SystemExit("Expected a Core gitlink")
            # Each ref carries its own checker. Materialize its exact manifest,
            # dependencies and sources, independent of the current submodule.
            archive = core_git("archive", "--format=tar", oid.decode())
            with tarfile.open(fileobj=BytesIO(archive)) as source:
                source.extractall(root / "core", filter="data")
            core_found = True
            continue
        if path.suffix not in {".rs", ".kt", ".kts", ".yml", ".yaml"}:
            continue
        if mode not in (b"100644", b"100755") or path.is_absolute() or ".." in path.parts:
            raise SystemExit("Expected a regular source file")
        files[path] = oid
    if not core_found:
        raise SystemExit("Missing Core revision")
    # Read raw blobs together. Checkout filters and unstaged edits must not
    # change what the native policy scanner sees.
    data = subprocess.check_output(["git", "cat-file", "--batch"],
                                   input=b"\n".join(files.values()) + b"\n")
    offset = 0
    for path, oid in files.items():
        end = data.index(b"\n", offset)
        actual, kind, size = data[offset:end].split()
        if actual != oid or kind != b"blob":
            raise SystemExit("Missing source blob")
        offset = end + 1
        yield path, data[offset:offset + int(size)]
        offset += int(size) + 1


def check_wire_values(sources):
    # These JNI tags cross the Kotlin/Rust boundary as primitive integers.
    # Their names and values must agree even if enum declarations are reordered.
    kotlin = Path("app/src/main/java/fi/refineid/android/core")
    native = Path("native/refineid-android-core/src")
    for prefix, kt, rs in (
        ("ENTRY_", "NativeContactlessCore.kt", "lib.rs"),
        ("REPLY_", "NativeCore.kt", "jni_card_exchange.rs"),
        ("CA_READ_STEP_", "NativeCardCa.kt", "lib.rs"),
    ):
        def values(path):
            constants = re.findall(
                rb"(?m)^(?:private )?const (?:val )?(" + prefix.encode() +
                rb"[A-Z0-9_]+)(?:: \w+)? = (\d+);?$", sources[path])
            return {key: int(value) for key, value in constants}

        assignments = re.findall(rb"(?m)^    ([A-Z0-9_]+)\((?:code = )?(" +
                                 prefix.encode() + rb"[A-Z0-9_]+)\),", sources[kotlin / kt])
        aliases = {b"UNKNOWN": b"MANUAL", b"PASSPORT": b"PASSPORT_CAN"} if prefix == "ENTRY_" else {}
        tags = values(native / rs)
        expected = {prefix.encode() + aliases.get(k, k): v for k, v in assignments}
        if set(expected) != set(tags) or any(k != v for k, v in expected.items()):
            raise SystemExit(f"JNI {prefix} enum assignments disagree with the native tags in {kt}")
        if not tags or tags != values(kotlin / kt) or len(set(tags.values())) != len(tags):
            raise SystemExit(f"JNI {prefix} tags must be distinct and match in {kt} and {rs}")


KOTLIN_TOKEN = re.compile(rb"""[A-Za-z0-9_]+|\x60[^\x60\n]*\x60|/\*|"{3}|["'{}]""")
HEX_DECODERS = {b"hexToByteArray", b"parseHex", b"decodeHex"}


def kotlin_identifiers(data):
    """Skip comments and quoted text, descending into template expressions."""
    stack = []
    pos = 0
    while pos < len(data):
        state = stack[-1] if stack else None
        if state == b"/*":
            if data.startswith(b"/*", pos):
                stack.append(state)
                pos += 2
            elif data.startswith(b"*/", pos):
                stack.pop()
                pos += 2
            else:
                pos += 1
        elif state in (b'"', b'"""', b"'"):
            if data.startswith(state, pos):
                stack.pop()
                pos += len(state)
            elif state != b'"""' and data.startswith(b"\\", pos):
                pos += 2
            elif state != b"'" and data.startswith(b"\x24{", pos):
                stack.append(b"{")
                pos += 2
            else:
                pos += 1
        elif data.startswith(b"//", pos):
            end = data.find(b"\n", pos)
            pos = len(data) if end < 0 else end
        elif token := KOTLIN_TOKEN.match(data, pos):
            value = token.group()
            if value in (b"/*", b'"', b'"""', b"'", b"{"):
                stack.append(value)
            elif value == b"}" and state == b"{":
                stack.pop()
            else:
                yield value.strip(b"\x60"), pos
            pos = token.end()
        else:
            pos += 1


def check_kotlin_numbers(path, data):
    if path.suffix != ".kt":
        return
    test = any(part == "src" and "test" in source_set.lower()
               for part, source_set in zip(path.parts, path.parts[1:]))
    core = any(parent.match("fi/refineid/android/core") for parent in path.parents)
    if b"modPow" not in data and not any(name in data for name in HEX_DECODERS):
        return
    # Imports and callable references count too. Pairing may decode a
    # received key, while card algorithms and their encodings belong in Core.
    for name, pos in kotlin_identifiers(data):
        if name != b"modPow" and name not in HEX_DECODERS:
            continue
        line = data.count(b"\n", 0, pos) + 1
        if name == b"modPow":
            raise SystemExit(f"{path}:{line}: delegate RSA operations to Core or a platform provider")
        if name in HEX_DECODERS and (test or core):
            reason = "construct fixtures from protocol fields" if test else "use Core for card encodings"
            raise SystemExit(f"{path}:{line}: {reason} instead of hex decoders")


def check(tree, root):
    sources = dict(stored_sources(tree, root))
    check_wire_values(sources)
    policy = Path("config/detekt/numbers.yml")
    flags = {line.strip() for line in sources[policy].decode().splitlines() if line.strip()
             and not line.lstrip().startswith("#")}
    required = {"style:", "MagicNumber:", "active: true", "excludes: []",
                "ignoreNamedArgument: false", "ignoreAnnotation: false", "ignoreEnums: false",
                "ignoreExtensionFunctions: false", "ignoreHashCodeFunction: false",
                "ignorePropertyDeclaration: false", "ignoreLocalVariableDeclaration: false",
                "ignoreCompanionObjectPropertyDeclaration: false"}
    if flags != required or sources[policy].count(b"active: true") != 2:
        raise SystemExit("Keep the full MagicNumber policy enabled for every source set")
    for path, data in sources.items():
        check_kotlin_numbers(path, data)
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        if path.suffix in {".kt", ".kts"} and re.search(
                rb"(?:Suppress(?:Warnings)?\s*\([^)]*MagicNumber|detekt:disable[^\n]*MagicNumber)", data):
            raise SystemExit(f"Remove MagicNumber suppression from {path}")
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(Path(tempfile.gettempdir()) / "refineid-android-numbers-target")
    subprocess.run(["cargo", "run", "--quiet", "--locked", "--manifest-path", root / "core/Cargo.toml",
                    "-p", "xtask", "--", "check-rust-tree", root / "native"], check=True, env=env)

    subprocess.run(["Scripts/gradle.sh", "--quiet", ":app:checkSnapshotNumbers",
                    f"-PnumberSnapshot={root}"], check=True)


if __name__ == "__main__":
    for snapshot in snapshots():
        with tempfile.TemporaryDirectory(prefix="android-numbers-") as directory:
            check(snapshot, Path(directory))
