#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Fast quality gates for the pre-commit hook: scoped to staged files so
# meta-only or single-crate Rust edits never run unrelated Gradle/Lint tasks.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

whatsup_files=$(git ls-files | grep -i -E '(^|/)WHATSUP\.md$' || true)
if [[ -n "$whatsup_files" ]]; then
    echo "WHATSUP.md files are forbidden:" >&2
    printf '%s\n' "$whatsup_files" >&2
    exit 1
fi

python3 -B -W error Scripts/TestDocumentationGate.py
python3 -B -W error Scripts/TestAndroidTestScripts.py
python3 -B -W error tools/test-push-scope.py

scope=$(python3 -B tools/push-scope.py --staged)
lane=$(printf '%s\n' "$scope" | sed -n 's/^LANE=//p')
crates=$(printf '%s\n' "$scope" | sed -n 's/^CRATES=//p')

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

case "$lane" in
    meta)
        run_shellcheck
        echo "pre-commit gates passed (meta-only)"
        ;;
    rust)
        run_shellcheck
        IFS=',' read -r -a crate_list <<< "$crates"
        for crate in "${crate_list[@]}"; do
            [[ -n "$crate" ]] || continue
            (cd "$crate" && cargo fmt --check)
        done
        echo "pre-commit gates passed (rust-only)"
        ;;
    *)
        # shellcheck source=Scripts/gradle-environment.sh
        source Scripts/gradle-environment.sh
        ./gradlew --quiet spotlessCheck detekt :app:detekt rustFormatCheck rappRustFormatCheck docSignRustFormatCheck shellCheck lintDebug
        echo "pre-commit gates passed"
        ;;
esac
