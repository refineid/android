#!/bin/sh
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
# Keep this script 100% POSIX sh compatible.
#
# Independent EU DSS 6.5.1 validation gate for Android's document signing
# surface (`native/refineid-doc-sign-android/tests/dss_gate.rs`,
# `security-review#63` A15). Reuses the pinned DSS lockfile and validator
# class from the `core` submodule (`core/tools/dss-gate/`), builds Android's
# `refineid-doc-sign-android` in release mode (`SigningBuild::Release`), and
# verifies both `ASiC-E` (`XAdES-BASELINE-LTA`) and `PAdES`
# (`PAdES-BASELINE-LTA`) reach `TOTAL_PASSED`.
#
# Usage:
#   sh tools/dss-gate.sh [test name filter]
set -eu

root=$(git rev-parse --show-toplevel)
cd "$root"

if command -v brew > /dev/null 2>&1; then
    rustup_bin="$(brew --prefix rustup 2> /dev/null)/bin"
    if [ -d "$rustup_bin" ]; then
        PATH="$rustup_bin:$HOME/.cargo/bin:$PATH"
        export PATH
    fi
fi

lock="$root/core/tools/dss-gate/dss.lock"
source_file="$root/core/tools/dss-gate/DssGate.java"
cache="${REFINEID_DSS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/refineid/dss-gate}"
central="https://repo1.maven.org/maven2"

fail() {
    echo "dss-gate: $*" >&2
    exit 1
}

[ -f "$lock" ] || fail "missing $lock (is core submodule initialized?)"
[ -f "$source_file" ] || fail "missing $source_file"

sha256() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$1" | cut -d ' ' -f 1
    else
        shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
}

jdk_bin() {
    for candidate in \
        "${JAVA_HOME:-}" \
        "$(/usr/libexec/java_home 2> /dev/null || true)" \
        "$(brew --prefix openjdk 2> /dev/null || true)" \
        "$(dirname "$(dirname "$(command -v javac 2> /dev/null || echo /nonexistent/bin/javac)")")"; do
        if [ -n "$candidate" ] && "$candidate/bin/java" -version > /dev/null 2>&1 \
            && "$candidate/bin/javac" -version > /dev/null 2>&1; then
            echo "$candidate/bin"
            return 0
        fi
    done
    return 1
}

bin=$(jdk_bin) || fail "no JDK found: install a JDK 17 or later or set JAVA_HOME"

mkdir -p "$cache"
classpath=""
while read -r digest coordinates; do
    case "$digest" in '' | '#'*) continue ;; esac
    group=$(echo "$coordinates" | cut -d : -f 1)
    artifact=$(echo "$coordinates" | cut -d : -f 2)
    version=$(echo "$coordinates" | cut -d : -f 3)
    jar="$cache/$artifact-$version.jar"
    if [ ! -f "$jar" ] || [ "$(sha256 "$jar")" != "$digest" ]; then
        url="$central/$(echo "$group" | tr . /)/$artifact/$version/$artifact-$version.jar"
        echo "dss-gate: fetching $coordinates"
        curl -fsSL -o "$jar.part" "$url" || fail "cannot fetch $url"
        if [ "$(sha256 "$jar.part")" != "$digest" ]; then
            rm -f "$jar.part"
            fail "$coordinates does not match its SHA-256 in core/tools/dss-gate/dss.lock"
        fi
        mv "$jar.part" "$jar"
    fi
    classpath="$classpath:$jar"
done < "$lock"
classpath=${classpath#:}

classes=$(mktemp -d "${TMPDIR:-/tmp}/refineid-android-dss-gate.XXXXXX")
trap 'rm -rf "$classes"' EXIT INT TERM
"$bin/javac" -nowarn -d "$classes" -cp "$classpath" "$source_file"

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/refineid-android-cargo-target}" \
REFINEID_DSS_JAVA="$bin/java" \
REFINEID_DSS_CLASSPATH="$classes:$classpath" \
    cargo test \
        --manifest-path "$root/native/refineid-doc-sign-android/Cargo.toml" \
        --release \
        --test dss_gate \
        -- --ignored --test-threads=1 "$@"
echo "dss-gate: Android ASiC-E (XAdES-BASELINE-LTA) and PAdES (PAdES-BASELINE-LTA) reached TOTAL_PASSED in EU DSS 6.5.1"
