// sign-index.yml, build job: no key here. Reads the gateway's state, verifies the previous signed index, downloads and
// re-checks every new release, applies the guards, and writes payload.json for the sign job.
// Usage: tsx scripts/build-index.ts previous.json payload.json
import { readFileSync, writeFileSync } from "node:fs";
import { DOWNLOADS_MS, MAX_PACK, download, hashPack } from "./lib/archive.js";
import { type Envelope, verifyEnvelope } from "./lib/canon.js";
import { DEFAULT_LIMITS, MAX_INDEX_BYTES, type Hashes, buildIndex, guardReport, type State } from "./lib/build.js";
import { runChecks } from "./lib/checks.js";
import { gateway } from "./lib/gateway.js";
import { escape, stop } from "./lib/stop.js";

const [, , prevPath = "previous.json", outPath = "payload.json"] = process.argv;
// Production lists are keyless; the key table only matters for development lists.
const keys = JSON.parse(readFileSync("keys/index-public.json", "utf8")) as Record<string, string>;
const prevRaw = readFileSync(prevPath, "utf8").trim();
const prev = JSON.parse(prevRaw || "{}") as Envelope | { index?: undefined; startAfter?: number };
const previous = prev.index ? (prev as Envelope) : null;
if (previous && !(await verifyEnvelope(previous, keys))) throw new Error("the previous published index does not verify: stop and investigate");

// In the workflow the state job fetched it (that job can reach the gateway; this one handles untrusted packs and cannot).
const state = (process.env.STATE_FILE ? JSON.parse(readFileSync(process.env.STATE_FILE, "utf8")) : await (await gateway("/index-state")).json()) as State;
const until = AbortSignal.timeout(DOWNLOADS_MS);
const { payload, added, revoked, lifted, refused } = await buildIndex({
  previous: previous?.index ?? null, startAfter: "startAfter" in prev ? prev.startAfter : undefined, state, now: new Date(), run: process.env.GITHUB_RUN_ID ?? "local", repo: process.env.GITHUB_REPOSITORY ?? "local",
  limits: { ...DEFAULT_LIMITS, allowMassChange: process.env.ALLOW_MASS_CHANGE === "true" },
  hashes: process.env.HASHES_FILE ? (JSON.parse(readFileSync(process.env.HASHES_FILE, "utf8")) as Hashes) : undefined,
  fetch: async (r, ident) => {
    // A release whose pack cannot be fetched from a repository (an upload held by the gateway, a moved repo) is left out of this index with a warning; one bad release must not stop the whole run.
    let pack: ReturnType<typeof hashPack>;
    try { pack = hashPack(await download(r.archive.at, MAX_PACK, until)); } catch (e) { return { archive: r.archive, files: [], checksPassed: false, unread: (e as Error).message }; }
    const c = runChecks(pack, { ident, rev: r.rev });
    return { archive: pack.archive, files: pack.files, checksPassed: c.errors.length === 0, why: c.errors.map((e) => e.code).join(", ") };
  },
}).catch((e: unknown) => stop(e, guardReport));
const out = JSON.stringify(payload), share = Math.round((Buffer.byteLength(out) / MAX_INDEX_BYTES) * 100);
writeFileSync(outPath, out);
if (share >= 75) console.log(`::warning title=The index is ${share} percent full::Once it is full, new releases are left out (revocations still go in). Every launcher downloads all of it.`);
console.log(`seq ${payload.seq}: ${added.length} added, ${revoked.length} revoked, ${lifted.length} revocations lifted`);
for (const l of lifted) console.log(`::notice::revocation lifted (overturned by two admins): ${l}`);
for (const r of refused) console.log(`::warning::not signed: ${escape(r)}`);
