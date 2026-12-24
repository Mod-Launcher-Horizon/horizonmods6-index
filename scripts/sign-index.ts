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
import { DEFAULT_LIMITS, type Hashes, type State } from "./lib/build.js";
import { checkSuccessor, withCurrentMarks } from "./lib/successor.js";

const [, , prevPath = "previous.json", statePath = "state.json", hashesPath = "hashes.json", inPath = "payload.json", outPath = "index.json"] = process.argv;
const keys = JSON.parse(readFileSync("keys/index-public.json", "utf8")) as Record<string, string>;
const prevRaw = readFileSync(prevPath, "utf8").trim();
const prev = JSON.parse(prevRaw || "{}") as Envelope | { index?: undefined; startAfter?: number };
const previous = prev.index ? (prev as Envelope) : null;
if (previous && !(await verifyEnvelope(previous, keys))) throw new Error("the previous signed index does not verify: stop and investigate");
const state = JSON.parse(readFileSync(statePath, "utf8")) as State;
const hashesRaw = readFileSync(hashesPath);
// Any job of a run can replace an artifact, the build job too; what the hash job gave as its output, only that job could write.
if (createHash("sha256").update(hashesRaw).digest("hex") !== process.env.HASHES_SHA256) throw new Error("the hashes are not the file the hash job wrote");
const hashes = JSON.parse(hashesRaw.toString("utf8")) as Hashes;
let index;
// The parser's own error quotes the file, which must not get into the log as it is.
try { index = JSON.parse(readFileSync(inPath, "utf8")); } catch { throw new Error("the payload is not readable JSON"); }
index = withCurrentMarks(index, state);
checkSuccessor(previous?.index ?? null, index, {
  state,
  startAfter: "startAfter" in prev ? prev.startAfter : undefined,
  limits: { ...DEFAULT_LIMITS, allowMassChange: process.env.ALLOW_MASS_CHANGE === "true" },
  freshStart: process.env.FRESH_START === "true",
  hashes,
  run: process.env.GITHUB_RUN_ID,
  repo: process.env.GITHUB_REPOSITORY,
});
const bundle = await sign(Buffer.from(canonicalJson(index)));
writeFileSync(outPath, JSON.stringify({ index, bundle }));
