// sign-index.yml, hash job: no key here. Downloads every release the next index would add and writes the sha256 of each file
// in it, and does nothing else with the packs. The build job takes only what gets the same hashes, and the sign job compares
// the payload with this list, so a build job that a pack took over cannot put hashes of its own into the index.
// Usage: tsx scripts/hash-releases.ts previous.json state.json hashes.json
import { readFileSync, writeFileSync } from "node:fs";
import { download, hashPack } from "./lib/archive.js";
import { type State, newReleases } from "./lib/build.js";
import type { Envelope, FileHash } from "./lib/canon.js";

const [, , prevPath = "previous.json", statePath = "state.json", outPath = "hashes.json"] = process.argv;
const prevRaw = readFileSync(prevPath, "utf8").trim();
// Not verified here: what this job leaves out or adds only decides which packs it reads. The others verify it.
const previous = prevRaw && prevRaw !== "{}" ? (JSON.parse(prevRaw) as Envelope).index : null;
const hashes: Record<string, { archive: string; files: FileHash[] }> = {};
let missed = 0;
for (const { key, release } of newReleases(previous, JSON.parse(readFileSync(statePath, "utf8")) as State)) {
  try {
    const pack = hashPack(await download(release.archive.at));
    hashes[key] = { archive: pack.archive.sha256, files: pack.files };
  } catch {
    missed++; // the build job says why it leaves this one out
  }
}
writeFileSync(outPath, JSON.stringify(hashes));
console.log(`${Object.keys(hashes).length} new releases hashed, ${missed} could not be read`);
