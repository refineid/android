#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
exec "$(dirname "$0")/../tools/install-hooks.sh" "$@"
