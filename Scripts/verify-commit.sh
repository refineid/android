#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen. Licensed under the Apache License, Version 2.0.
set -euo pipefail
exec "$(dirname "$0")/../tools/verify-commit.sh" "$@"
