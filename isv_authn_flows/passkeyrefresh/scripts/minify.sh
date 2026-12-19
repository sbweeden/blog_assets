#!/usr/bin/env bash
#
# Minify passkeyhelpers_unminified.js into passkeyhelpers.js so it fits within the
# 300 KB (307200 bytes) limit for ISV custom JavaScript files.
#
# Uses terser with compression only (no name mangling), which strips comments and
# whitespace and applies safe code simplifications.
#
# Requires: node and npx (terser is downloaded on first run).
#
# Usage: ./minify.sh

set -euo pipefail

TERSER_VERSION="5.51.4"
MAX_FILE_SIZE_BYTES=307200

cd "$(dirname "${BASH_SOURCE[0]}")"

SRC="passkeyhelpers_unminified.js"
OUT="passkeyhelpers.js"

[[ -f "$SRC" ]] || { echo "ERROR: $SRC not found" >&2; exit 1; }
command -v npx >/dev/null 2>&1 || { echo "ERROR: npx (Node.js) is required" >&2; exit 1; }

# Write to a temp file first so a failed run never clobbers the existing output.
TMP_OUT="$(mktemp "${TMPDIR:-/tmp}/passkeyhelpers.XXXXXX")"
trap 'rm -f "$TMP_OUT"' EXIT

npx --yes "terser@${TERSER_VERSION}" "$SRC" --compress -o "$TMP_OUT"

SRC_SIZE=$(wc -c < "$SRC" | tr -d ' ')
OUT_SIZE=$(wc -c < "$TMP_OUT" | tr -d ' ')

if (( OUT_SIZE > MAX_FILE_SIZE_BYTES )); then
  echo "ERROR: minified size ($OUT_SIZE bytes) still exceeds the limit ($MAX_FILE_SIZE_BYTES bytes); $OUT not updated" >&2
  exit 1
fi

cp "$TMP_OUT" "$OUT"
echo "Minified $SRC ($SRC_SIZE bytes) -> $OUT ($OUT_SIZE bytes)"
