#!/usr/bin/env bash
# scripts/rules.yar with the real scanner (ci.yml): the rules compile, match what they name and nothing in a plain file.
set -euo pipefail
t=$(mktemp -d)
mkdir -p "$t/plain" "$t/bad"
echo "just a readme about powershell" > "$t/plain/readme.txt"
printf 'x https://discord.com/api/webhooks/1/abc x' > "$t/bad/a.dll"
python3 -I -c 'import sys; open(sys.argv[1], "wb").write("discord\\Local Storage\\leveldb".encode("utf-16-le"))' "$t/bad/b.dll"
[ -z "$(bash scripts/yara.sh "$t/plain")" ] || { echo "plain: unexpected match"; exit 1; }
got=$(bash scripts/yara.sh "$t/bad" | cut -d' ' -f1 | sort | tr '\n' ' ')
[ "$got" = "Data_Sent_To_Chat_Service Discord_Token_Files " ] || { echo "bad: got '$got'"; exit 1; }
# the longest name a pack may have (zip-names.ts MAX_NAME), in a folder of its own as in the workflows
long="$t/long/$(printf 'a%.0s' {1..250})/$(printf 'b%.0s' {1..250})/$(printf 'c%.0s' {1..250})/$(printf 'd%.0s' {1..250})/$(printf 'e%.0s' {1..14})"
mkdir -p "$long" && cp "$t/bad/a.dll" "$long/x.dll"
[ "$(bash scripts/yara.sh "$t/long" | cut -d' ' -f1)" = "Data_Sent_To_Chat_Service" ] || { echo "long: not scanned"; exit 1; }
# a file the scanner may not read is a failed scan, never "nothing found"
chmod 000 "$t/plain/readme.txt"
if bash scripts/yara.sh "$t/plain" > /dev/null 2>&1; then echo "locked: read as scanned"; exit 1; fi
echo ok
