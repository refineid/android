#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Advances the refineid/core Git submodule to origin/main and refreshes the
# three native crate Cargo.lock files against it.
# Set CARGO_NET_OFFLINE=true to keep the locked core revision.

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

if [[ "${CARGO_NET_OFFLINE:-}" == "true" ]]; then
    exit 0
fi

git submodule update --remote --quiet core

for crate in \
    native/refineid-android-core \
    native/refineid-rapp-android \
    native/refineid-doc-sign-android; do
    (cd "$crate" && cargo check --quiet --lib)
done
