#!/usr/bin/env bash
# Runs our YARA rules over a folder. Prints "<rule> <file>" for each match on stdout; a failing scan exits non-zero, so it
# is never read as "nothing found".
# Usage: yara.sh <folder>
set -euo pipefail
exec yara --recursive --no-follow-symlinks --no-warnings "$(dirname "$0")/rules.yar" "$1"
