// sign-index.yml, hash job: no key here. Downloads every release the next index would add and writes the sha256 of each file
// in it, and does nothing else with the packs. The build job takes only what gets the same hashes, and the sign job compares
// the payload with this list, so a build job that a pack took over cannot put hashes of its own into the index.
// Usage: tsx scripts/hash-releases.ts previous.json state.json hashes.json
import { readFileSync, writeFileSync } from "node:fs";
import { DOWNLOADS_MS } from "./lib/archive.js";
import { type State, newReleases, shown } from "./lib/build.js";
import type { Envelope } from "./lib/canon.js";
import { hashReleases } from "./lib/hash.js";
import { escape } from "./lib/stop.js";

const [, , prevPath = "previous.json", statePath = "state.json", outPath = "hashes.json"] = process.argv;
const prevRaw = readFileSync(prevPath, "utf8").trim();
// Not verified here: what this job leaves out or adds only decides which packs it reads. The others verify it.
const previous = prevRaw && prevRaw !== "{}" ? (JSON.parse(prevRaw) as Envelope).index : null;
const todo = newReleases(previous, JSON.parse(readFileSync(statePath, "utf8")) as State);
const { hashes, missed } = await hashReleases(todo, AbortSignal.timeout(DOWNLOADS_MS));
writeFileSync(outPath, JSON.stringify(hashes));
for (const m of missed) console.log(`::warning::not hashed: ${escape(`${shown(m.key)}: ${m.why}`)}`);
console.log(`${Object.keys(hashes).length} new releases hashed, ${missed.length} could not be read`);
