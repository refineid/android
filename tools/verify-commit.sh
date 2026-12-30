#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Fast code hygiene for the pre-commit hook: scoped strictly to staged files.
# Runs only fast formatting/static checks (never unit/emulator tests or builds);
# deeper tests and lint run in pre-push without repeating these checks.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

whatsup_files=$(git ls-files | grep -i -E '(^|/)WHATSUP\.md$' || true)
if [[ -n "$whatsup_files" ]]; then
    echo "WHATSUP.md files are forbidden:" >&2
    printf '%s\n' "$whatsup_files" >&2
    exit 1
fi

python3 -B tools/check-spdx-headers.py --staged
python3 -B tools/check-loopback-binds.py --staged

scope=$(python3 -B tools/push-scope.py --staged)
lane=$(printf '%s\n' "$scope" | sed -n 's/^LANE=//p')
crates=$(printf '%s\n' "$scope" | sed -n 's/^CRATES=//p')
need_shell=$(printf '%s\n' "$scope" | sed -n 's/^SHELL=//p')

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

if [[ "$need_shell" == "1" ]]; then
    run_shellcheck
fi

if [[ "$lane" != meta ]]; then
    python3 -B tools/check-numbers.py --staged
fi

case "$lane" in
    meta)
        echo "pre-commit gates passed (meta-only)"
        ;;
    rust)
        IFS=',' read -r -a crate_list <<< "$crates"
        for crate in "${crate_list[@]}"; do
            [[ -n "$crate" ]] || continue
            (cd "$crate" && cargo fmt --check)
        done
        echo "pre-commit gates passed (rust-only)"
        ;;
    kotlin)
        # shellcheck source=Scripts/gradle-environment.sh
        source Scripts/gradle-environment.sh
        ./gradlew --quiet spotlessCheck :app:detekt
        echo "pre-commit gates passed (kotlin-only)"
        ;;
    *)
        # shellcheck source=Scripts/gradle-environment.sh
        source Scripts/gradle-environment.sh
        ./gradlew --quiet spotlessCheck detekt :app:detekt rustFormatCheck rappRustFormatCheck docSignRustFormatCheck
        echo "pre-commit gates passed"
        ;;
esac
