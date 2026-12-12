#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
#
# Configure Git to run the mandatory hooks in git/hook/.

set -euo pipefail
cd "$(dirname "$0")/.."

git config core.hooksPath git/hook
echo "Git hooks configured: core.hooksPath = git/hook"
