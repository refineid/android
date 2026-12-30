#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Smart pre-push quality floor: classifies pushed changes with tools/push-scope.py
# so each lane runs only its deeper tests/audits without duplicating pre-commit
# formatting or shellcheck. Recheck numeric policy on the outgoing tree.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

remote="${1:-origin}"
updates=$(mktemp "${TMPDIR:-/tmp}/android-verify-push.XXXXXX")
trap 'rm -f "$updates"' EXIT INT TERM
if [[ ! -t 0 ]]; then
    cat > "$updates"
fi

if [[ -s "$updates" ]]; then
    scope=$(python3 -B tools/push-scope.py "$remote" < "$updates")
else
    scope=$(printf 'LANE=full\nCRATES=native/refineid-android-core,native/refineid-rapp-android,native/refineid-doc-sign-android\nDSS=1\nPY_SCRIPTS=1\nSHELL=1\n')
fi

lane=$(printf '%s\n' "$scope" | sed -n 's/^LANE=//p')
crates=$(printf '%s\n' "$scope" | sed -n 's/^CRATES=//p')
need_dss=$(printf '%s\n' "$scope" | sed -n 's/^DSS=//p')
need_py_scripts=$(printf '%s\n' "$scope" | sed -n 's/^PY_SCRIPTS=//p')

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/refineid-android-cargo-target}"

audit_crate() {
    local crate="$1"
    if command -v cargo-audit > /dev/null 2>&1 || cargo audit --version > /dev/null 2>&1; then
        (cd "$crate" && cargo audit -D warnings)
    fi
    if [[ -d "$crate/supply-chain" ]]; then
        if command -v cargo-vet > /dev/null 2>&1 || cargo vet --version > /dev/null 2>&1; then
            (cd "$crate" && cargo vet --locked)
        else
            echo "note: cargo-vet not installed; skipping local supply-chain audit for $crate" >&2
        fi
    fi
}

if [[ "$need_py_scripts" == "1" ]]; then
    python3 -B -W error Scripts/TestDocumentationGate.py
    python3 -B -W error Scripts/TestAndroidTestScripts.py
    python3 -B -W error tools/test-push-scope.py
fi

if [[ "$lane" != meta ]]; then
    python3 -B tools/check-numbers.py --push < "$updates"
fi

case "$lane" in
    meta)
        ;;
    rust)
        IFS=',' read -r -a crate_list <<< "$crates"
        for crate in "${crate_list[@]}"; do
            [[ -n "$crate" ]] || continue
            (cd "$crate" && cargo test --locked && cargo clippy --all-targets --locked -- -D warnings)
            audit_crate "$crate"
        done
        ;;
    kotlin)
        # shellcheck source=Scripts/gradle-environment.sh
        source Scripts/gradle-environment.sh
        ./gradlew :app:detekt :app:testDebugUnitTest :app:lintDebug
        ;;
    *)
        # shellcheck source=Scripts/gradle-environment.sh
        source Scripts/gradle-environment.sh
        ./gradlew :app:check rustClippy rappRustClippy docSignRustClippy \
            -PrefineidAndroidAbis=arm64-v8a \
            -x spotlessCheck \
            -x rustFormatCheck -x rappRustFormatCheck -x docSignRustFormatCheck
        for crate in \
            native/refineid-android-core \
            native/refineid-rapp-android \
            native/refineid-doc-sign-android; do
            audit_crate "$crate"
        done
        ;;
esac

if [[ "$need_dss" == "1" ]]; then
    sh tools/dss-gate.sh
fi

echo "pre-push gates passed ($lane)"
