#!/usr/bin/env bash
# Copyright 2026 Petri Koistinen
# SPDX-License-Identifier: Apache-2.0

# Stamp the same release pair used by RefineID-Apple:
#
#   versionName = YY.M.D
#   buildNumber = HHMM
#
# Every component is UTC and the date has no zero padding. Gradle derives the
# globally increasing Android versionCode as YYMMDD000 + H * 10 + M / 10.
#
# Usage:
#   Scripts/stamp-version.sh                  # always update date, buildNumber, and native crates
#   Scripts/stamp-version.sh --if-date-changed # no-op if version.properties and all native crates already match today UTC
#   Scripts/stamp-version.sh --dry-run        # print what would be stamped

set -euo pipefail
cd "$(dirname "$0")/.."

read -r yy mm dd hh mn <<<"$(date -u '+%y %m %d %H %M')"
version="${yy}.$((10#$mm)).$((10#$dd))"
build=$((10#$hh * 100 + 10#$mn))
version_code=$((10#$yy * 10000000 + 10#$mm * 100000 + 10#$dd * 1000 + 10#$hh * 10 + 10#$mn / 10))

if_date_changed=0
case "${1:-}" in
  --dry-run)
    echo "would stamp ${version} (${build}), versionCode ${version_code}"
    exit 0
    ;;
  --if-date-changed)
    if_date_changed=1
    ;;
  "") ;;
  *)
    echo "unknown argument: ${1}" >&2
    exit 2
    ;;
esac

properties="version.properties"
[[ "$(grep -c '^versionName=' "$properties")" -eq 1 ]] || {
  echo "${properties} must contain exactly one versionName" >&2
  exit 1
}
[[ "$(grep -c '^buildNumber=' "$properties")" -eq 1 ]] || {
  echo "${properties} must contain exactly one buildNumber" >&2
  exit 1
}

native_crates=(
  "native/refineid-android-core"
  "native/refineid-rapp-android"
  "native/refineid-doc-sign-android"
)

if [[ "$if_date_changed" -eq 1 ]]; then
  current_prop_version=$(sed -n 's/^versionName=//p' "$properties")
  needs_stamp=0
  if [[ "$current_prop_version" != "$version" ]]; then
    needs_stamp=1
  else
    for crate_dir in "${native_crates[@]}"; do
      manifest="${crate_dir}/Cargo.toml"
      if [[ -f "$manifest" ]]; then
        crate_version=$(grep '^version = ' "$manifest" | head -n 1 | cut -d '"' -f 2)
        if [[ "$crate_version" != "$version" ]]; then
          needs_stamp=1
          break
        fi
      fi
    done
  fi
  if [[ "$needs_stamp" -eq 0 ]]; then
    exit 0
  fi
fi

temporary="$(mktemp "${properties}.tmp.XXXXXX")"
trap 'rm -f "$temporary"' EXIT
chmod 0644 "$temporary"
awk -v version="$version" -v build="$build" '
  /^versionName=/ { print "versionName=" version; next }
  /^buildNumber=/ { print "buildNumber=" build; next }
  { print }
' "$properties" >"$temporary"
mv "$temporary" "$properties"
trap - EXIT

for crate_dir in "${native_crates[@]}"; do
  manifest="${crate_dir}/Cargo.toml"
  lockfile="${crate_dir}/Cargo.lock"
  if [[ -f "$manifest" ]]; then
    old_version=$(grep '^version = ' "$manifest" | head -n 1 | cut -d '"' -f 2)
    crate_name=$(grep '^name = ' "$manifest" | head -n 1 | cut -d '"' -f 2)
    if [[ "$old_version" != "$version" ]]; then
      tmp_manifest="$(mktemp "${manifest}.tmp.XXXXXX")"
      awk -v version="$version" '
        /^version = "/ && !done { sub(/"[^"]*"/, "\"" version "\""); done=1 }
        { print }
      ' "$manifest" >"$tmp_manifest"
      mv "$tmp_manifest" "$manifest"

      if [[ -f "$lockfile" ]]; then
        tmp_lock="$(mktemp "${lockfile}.tmp.XXXXXX")"
        awk -v pkg="$crate_name" -v old="$old_version" -v version="$version" '
          function flush_package(    i, line) {
            for (i = 0; i < count; i++) {
              line = lines[i]
              if (matches_pkg && !has_source && line == "version = \"" old "\"") {
                line = "version = \"" version "\""
              }
              print line
            }
            in_package=0; count=0; has_source=0; matches_pkg=0
          }
          /^\[\[package\]\]/ { in_package=1; count=0; has_source=0; matches_pkg=0 }
          in_package {
            lines[count++] = $0
            if ($0 == "name = \"" pkg "\"") matches_pkg=1
            if ($0 ~ /^source = /) has_source=1
            if ($0 == "") flush_package()
            next
          }
          { print }
          END { if (in_package) flush_package() }
        ' "$lockfile" >"$tmp_lock"
        mv "$tmp_lock" "$lockfile"
      fi
    fi
  fi
done

echo "stamped ${version} (${build}), versionCode ${version_code}"
