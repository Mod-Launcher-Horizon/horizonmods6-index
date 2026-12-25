#!/usr/bin/env bash
# Scans a folder with ClamAV and prints clean, found or error. By default ClamAV skips what is over its limits and still says
# "clean", so the limits are raised to what a pack may hold (archive.ts PACK_LIMITS; ClamAV itself reads files up to 2 GB), and
# a file still over one, or locked with a password, counts as an error: nobody looked at all of it, so a moderator has to.
# Usage: clamav.sh <folder> [more clamscan options]
out=$(clamscan -r --infected --no-summary --alert-exceeds-max=yes --alert-encrypted=yes --max-dir-recursion=10000 --max-filesize=2000M --max-scansize=4000M --max-scantime=600000 "$@")
code=$?
echo "$out" >&2
case $code in
  0) echo clean ;;
  1) if grep ' FOUND$' <<< "$out" | grep -qvE ': Heuristics\.(Limits\.Exceeded|Encrypted)[^ ]* FOUND$'; then echo found; else echo error; fi ;;
  *) echo error ;;
esac
