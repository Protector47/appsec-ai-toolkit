#!/usr/bin/env bash
# Fails if any tracked text file contains an em dash or en dash.
set -euo pipefail
cd "$(dirname "$0")/.."
pattern=$'\u2014|\u2013'
if git ls-files -z | xargs -0 grep -nP "$pattern" --binary-files=without-match; then
  echo "Found em/en dash characters. Replace them with commas, periods, colons, or parentheses." >&2
  exit 1
fi
echo "Style check passed."
