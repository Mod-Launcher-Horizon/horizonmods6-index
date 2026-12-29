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
echo ok
