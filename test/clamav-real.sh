#!/usr/bin/env bash
# scripts/clamav.sh with the real scanner and one signature of our own (ci.yml): what it did not read must never be "clean".
set -euo pipefail
t=$(mktemp -d)
printf 'horizon test sample, harmless' > "$t/sample"
echo "$(md5sum < "$t/sample" | cut -d' ' -f1):$(stat -c %s "$t/sample"):Horizon.Test.Sample" > "$t/own.hdb"
expect() { # <wanted> <folder>
  got=$(bash scripts/clamav.sh "$t/$2" -d "$t/own.hdb" 2> "$t/log") || true
  [ "$got" = "$1" ] || { cat "$t/log"; echo "$2: wanted $1, got $got"; exit 1; }
  echo "$2: $got"
}
mkdir -p "$t/plain" "$t/sampled" "$t/locked" "$t/big"
echo hello > "$t/plain/readme.txt"; expect clean plain
cp "$t/sample" "$t/sampled/"; expect found sampled
deep="$t/deep/$(printf 'd/%.0s' {1..40})"; mkdir -p "$deep"; cp "$t/sample" "$deep"; expect found deep
(cd "$t/locked" && zip -q -P secret x.zip ../sample); expect error locked
truncate -s 2100M "$t/big/huge.bin"; expect error big
