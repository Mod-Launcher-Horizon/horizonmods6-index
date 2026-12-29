#!/usr/bin/env bash
# Runs our YARA rules over a folder. Prints "<rule> <file>" for each match on stdout; a failing scan exits non-zero, so it
# is never read as "nothing found". yara itself still exits 0 when it could not read a file, so its complaints count too.
# Usage: yara.sh <folder>
set -euo pipefail
err=$(mktemp)
trap 'rm -f "$err"' EXIT
code=0
yara --recursive --no-follow-symlinks --no-warnings "$(dirname "$0")/rules.yar" "$1" 2> "$err" || code=$?
cat "$err" >&2
# written out: "set -e" does not act on a failure inside an && list
[ "$code" = 0 ] || exit 1
if grep -qiE 'error|denied|could not' "$err"; then exit 1; fi
# a folder yara may not open is skipped without a word
[ -z "$(find "$1" ! -readable -print -quit 2>&1)" ]
