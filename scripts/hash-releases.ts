// sign-index.yml, hash job: no key here. Downloads every release the next index would add and writes the sha256 of each file
// in it, and does nothing else with the packs. The build job takes only what gets the same hashes, and the sign job compares
// the payload with this list, so a build job that a pack took over cannot put hashes of its own into the index.
// Usage: tsx scripts/hash-releases.ts previous.json state.json hashes.json
import { execFileSync } from "node:child_process";
import { createHash, randomInt } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { DOWNLOADS_MS, MAX_PACK, download } from "./lib/archive.js";
import { type State, newReleases } from "./lib/build.js";
import type { Envelope, FileHash } from "./lib/canon.js";
import { byPath } from "./lib/shape.js";

const [, , prevPath = "previous.json", statePath = "state.json", outPath = "hashes.json"] = process.argv;
const prevRaw = readFileSync(prevPath, "utf8").trim();
// Not verified here: what this job leaves out or adds only decides which packs it reads. The others verify it.
const previous = prevRaw && prevRaw !== "{}" ? (JSON.parse(prevRaw) as Envelope).index : null;
const hashes: Record<string, { archive: string; files: FileHash[] }> = {};
const until = AbortSignal.timeout(DOWNLOADS_MS);
const dir = mkdtempSync(join(tmpdir(), "hash-")), file = join(dir, "pack");
let missed = 0;
const todo = newReleases(previous, JSON.parse(readFileSync(statePath, "utf8")) as State);
// From another one every run: a few hosts that never answer use up the time, and must not do so before the same releases always.
const first = randomInt(Math.max(todo.length, 1));
for (const { key, release } of [...todo.slice(first), ...todo.slice(0, first)]) {
  try {
    const bytes = await download(release.archive.at, MAX_PACK, until);
    writeFileSync(file, bytes);
    const out = execFileSync("python3", ["-I", fileURLToPath(new URL("hash-zip.py", import.meta.url)), file], { encoding: "utf8", timeout: 60_000, maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
    hashes[key] = { archive: createHash("sha256").update(bytes).digest("hex"), files: (JSON.parse(out) as FileHash[]).sort(byPath) };
  } catch {
    missed++; // the build job says why it leaves this one out
  }
}
rmSync(dir, { recursive: true, force: true });
writeFileSync(outPath, JSON.stringify(hashes));
console.log(`${Object.keys(hashes).length} new releases hashed, ${missed} could not be read`);
