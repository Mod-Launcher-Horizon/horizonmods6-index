# The sha256 of every file in a pack, as JSON, for hash-releases.ts. Python's own zip reader on purpose: the build job unpacks
# with fflate, and a flaw in one reader is not in the other, so a pack the two read differently is not signed.
# Usage: python3 -I scripts/hash-zip.py pack.hzpack
import hashlib, json, stat, sys, zipfile

ENTRIES, UNPACKED, ENTRY = 10_000, 4 * 1024**3, 2 * 1024**3  # PACK_LIMITS in lib/archive.ts

files, seen, total = [], set(), 0
with zipfile.ZipFile(sys.argv[1]) as z:
    if len(z.infolist()) > ENTRIES:
        sys.exit("too many entries")
    for info in z.infolist():
        # orig_filename: `filename` is already cut at a NUL byte
        name = info.orig_filename
        if name in seen or stat.S_ISLNK(info.external_attr >> 16):
            sys.exit("a name twice, or a link")
        seen.add(name)
        if name.endswith("/"):
            continue
        digest, size = hashlib.sha256(), 0
        with z.open(info) as f:
            while part := f.read(1 << 20):
                size, total = size + len(part), total + len(part)
                if size > ENTRY or total > UNPACKED:
                    sys.exit("too large when unpacked")
                digest.update(part)
        files.append({"path": name, "sha256": digest.hexdigest(), "size": size})
json.dump(files, sys.stdout)
