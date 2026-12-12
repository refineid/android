#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Smart pre-push quality floor: classifies pushed changes with tools/push-scope.py
# so meta-only or single-crate Rust pushes run their exact required gates, while
# Kotlin/Gradle/core pushes run the full `./gradlew check`, Rust advisory audit,
# and EU DSS 6.5.1 validation gate (`tools/dss-gate.sh`).

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

remote="${1:-origin}"
updates=$(mktemp "${TMPDIR:-/tmp}/android-verify-push.XXXXXX")
trap 'rm -f "$updates"' EXIT INT TERM
if [[ ! -t 0 ]]; then
    cat > "$updates"
fi

python3 -B -W error Scripts/TestDocumentationGate.py
python3 -B -W error Scripts/TestAndroidTestScripts.py
python3 -B -W error tools/test-push-scope.py

if [[ -s "$updates" ]]; then
    scope=$(python3 -B tools/push-scope.py "$remote" < "$updates")
else
    scope=$(printf 'LANE=full\nCRATES=native/refineid-android-core,native/refineid-rapp-android,native/refineid-doc-sign-android\nDSS=1\n')
fi

lane=$(printf '%s\n' "$scope" | sed -n 's/^LANE=//p')
crates=$(printf '%s\n' "$scope" | sed -n 's/^CRATES=//p')
need_dss=$(printf '%s\n' "$scope" | sed -n 's/^DSS=//p')

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/refineid-android-cargo-target}"

run_shellcheck() {
    if command -v shellcheck > /dev/null 2>&1; then
        shellcheck --shell=bash \
            git/hook/commit-msg git/hook/pre-commit git/hook/pre-push \
            tools/dss-gate.sh tools/install-hooks.sh tools/update-core.sh \
            tools/verify-commit.sh tools/verify-push.sh \
            Scripts/agent-housekeeping.sh Scripts/audit-dependencies.sh \
            Scripts/bootstrap-macos.sh Scripts/build-release-apk.sh \
            Scripts/gradle-environment.sh Scripts/install-device.sh \
            Scripts/install-hooks.sh Scripts/release-play-store.sh \
            Scripts/sign-release-bundle.sh Scripts/stamp-version.sh \
            Scripts/verify-commit.sh Scripts/verify-push.sh
    fi
}

audit_crate() {
    local crate="$1"
    if command -v cargo-audit > /dev/null 2>&1 || cargo audit --version > /dev/null 2>&1; then
        (cd "$crate" && cargo audit -D warnings)
    fi
}

case "$lane" in
    meta)
        run_shellcheck
        ;;
    rust)
        run_shellcheck
        IFS=',' read -r -a crate_list <<< "$crates"
        for crate in "${crate_list[@]}"; do
            [[ -n "$crate" ]] || continue
            (cd "$crate" && cargo fmt --check && cargo test --locked && cargo clippy --all-targets --locked -- -D warnings)
            audit_crate "$crate"
        done
        ;;
    *)
        # shellcheck source=Scripts/gradle-environment.sh
        source Scripts/gradle-environment.sh
        ./gradlew check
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
