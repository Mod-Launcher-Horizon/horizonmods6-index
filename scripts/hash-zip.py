# The sha256 of every file in a pack, as JSON, for lib/hash.ts. Python's own zip reader on purpose: the build job unpacks
# with fflate, and a flaw in one reader is not in the other, so a pack the two read differently is not signed.
# Whatever stops it is said in our own words: names in a pack may be hostile, and this ends up in the run's log.
# Usage: python3 -I scripts/hash-zip.py pack.hzpack <most entries> <most bytes unpacked> <most bytes of one entry>
import hashlib, json, stat, sys, zipfile


def hashes(path, entries, unpacked, entry):
    files, seen, total = [], set(), 0
    with zipfile.ZipFile(path) as z:
        if len(z.infolist()) > entries:
            sys.exit("the pack has too many entries")
        for info in z.infolist():
            # orig_filename: `filename` is already cut at a NUL byte
            name = info.orig_filename
            if name in seen or stat.S_ISLNK(info.external_attr >> 16):
                sys.exit("the pack has a name twice, or a link")
            seen.add(name)
            if name.endswith("/"):
                continue
            digest, size = hashlib.sha256(), 0
            with z.open(info) as f:
                while part := f.read(1 << 20):
                    size, total = size + len(part), total + len(part)
                    if size > entry or total > unpacked:
                        sys.exit("the pack is too large when unpacked")
                    digest.update(part)
            files.append({"path": name, "sha256": digest.hexdigest(), "size": size})
    return files


try:
    json.dump(hashes(sys.argv[1], *map(int, sys.argv[2:5])), sys.stdout)
except Exception as e:
    sys.exit(f"the pack is not a zip Python can read ({type(e).__name__})")
