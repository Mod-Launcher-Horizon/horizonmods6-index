// sign-index.yml, sign job: signs keyless. No key exists: Sigstore issues a short-lived certificate for this workflow's
// own identity (sign-index.yml on main; the job needs `permissions: id-token: write`) and records the signature in the
// public Rekor log. Reads nothing untrusted but the payload it checks: before signing, it checks the payload against the
// previous signed index and the gateway's state (successor.ts), both fetched by this job, because the build job that wrote it
// handled untrusted packs. The hashes of new files are compared with those of the hash job, which only hashes.
// Usage: tsx scripts/sign-index.ts previous.json state.json hashes.json payload.json index.json
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { sign } from "sigstore";
import { canonicalJson, type Envelope, verifyEnvelope } from "./lib/canon.js";
import { DEFAULT_LIMITS, GuardError, type Hashes, type State, adultMarks, shown, signReport } from "./lib/build.js";
import { escape, stop } from "./lib/stop.js";
import { checkSuccessor, issuedNow, withCurrentMarks } from "./lib/successor.js";

const [, , prevPath = "previous.json", statePath = "state.json", hashesPath = "hashes.json", inPath = "payload.json", outPath = "index.json"] = process.argv;
/** Any job of a run can replace an artifact; what a job gave as its output, only that job could write. */
function fromJob(path: string, sha256: string | undefined, what: string): string {
  const raw = readFileSync(path);
  if (createHash("sha256").update(raw).digest("hex") !== sha256) throw new GuardError(what);
  return raw.toString("utf8");
}

async function main() {
  const keys = JSON.parse(readFileSync("keys/index-public.json", "utf8")) as Record<string, string>;
  const prevRaw = readFileSync(prevPath, "utf8").trim();
  const prev = JSON.parse(prevRaw || "{}") as Envelope | { index?: undefined; startAfter?: number };
  const previous = prev.index ? (prev as Envelope) : null;
  if (previous && !(await verifyEnvelope(previous, keys))) throw new GuardError("the previous signed index does not verify: stop and investigate");
  const state = JSON.parse(readFileSync(statePath, "utf8")) as State;
  const hashes = JSON.parse(fromJob(hashesPath, process.env.HASHES_SHA256, "the hashes are not the file the hash job wrote")) as Hashes;
  const payload = fromJob(inPath, process.env.PAYLOAD_SHA256, "the payload is not the file the build job wrote");
  let index;
  // The parser's own error quotes the file, which must not get into the log as it is.
  try { index = issuedNow(JSON.parse(payload)); } catch { throw new GuardError("the payload is not readable JSON"); }
  const limits = { ...DEFAULT_LIMITS, allowMassChange: process.env.ALLOW_MASS_CHANGE === "true" };
  index = withCurrentMarks(previous?.index ?? null, index, state, limits);
  const { held } = adultMarks(previous?.index ?? null, state, limits);
  if (held.length) console.log(`::warning title=18+ marks are waiting::${escape(`${held.length} mods changed their 18+ mark at once (limit ${limits.maxMarkChanges}): the marks stay as they were signed until a maintainer starts sign-index by hand with allow_mass_change. Check these in the admin panel first: ${held.map(shown).join(", ")}`)}`);
  checkSuccessor(previous?.index ?? null, index, {
    state,
    startAfter: "startAfter" in prev ? prev.startAfter : undefined,
    limits,
    freshStart: process.env.FRESH_START === "true",
    hashes,
    run: process.env.GITHUB_RUN_ID,
    repo: process.env.GITHUB_REPOSITORY,
  });
  const bundle = await sign(Buffer.from(canonicalJson(index))).catch((e: unknown) => { throw new GuardError(`Sigstore did not sign: ${(e as Error).message}`); });
  writeFileSync(outPath, JSON.stringify({ index, bundle }));
}
await main().catch((e: unknown) => stop(e, signReport));
