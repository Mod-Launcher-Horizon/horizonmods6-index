// sign-index.yml, sign job: signs keyless. No key exists: Sigstore issues a short-lived certificate for this workflow's
// own identity (sign-index.yml on main; the job needs `permissions: id-token: write`) and records the signature in the
// public Rekor log. Reads nothing untrusted but the payload it checks: before signing, it checks the payload against the
// previous signed index and the gateway's state (successor.ts), both fetched by this job, because the build job that wrote it
// handled untrusted packs.
// Usage: tsx scripts/sign-index.ts previous.json state.json payload.json index.json
import { readFileSync, writeFileSync } from "node:fs";
import { sign } from "sigstore";
import { canonicalJson, type Envelope, verifyEnvelope } from "./lib/canon.js";
import { DEFAULT_LIMITS, type State } from "./lib/build.js";
import { checkSuccessor, withCurrentMarks } from "./lib/successor.js";

const [, , prevPath = "previous.json", statePath = "state.json", inPath = "payload.json", outPath = "index.json"] = process.argv;
const keys = JSON.parse(readFileSync("keys/index-public.json", "utf8")) as Record<string, string>;
const prevRaw = readFileSync(prevPath, "utf8").trim();
const prev = JSON.parse(prevRaw || "{}") as Envelope | { index?: undefined; startAfter?: number };
const previous = prev.index ? (prev as Envelope) : null;
if (previous && !(await verifyEnvelope(previous, keys))) throw new Error("the previous signed index does not verify: stop and investigate");
const state = JSON.parse(readFileSync(statePath, "utf8")) as State;
const index = withCurrentMarks(JSON.parse(readFileSync(inPath, "utf8")), state);
checkSuccessor(previous?.index ?? null, index, {
  state,
  startAfter: "startAfter" in prev ? prev.startAfter : undefined,
  limits: { ...DEFAULT_LIMITS, allowMassChange: process.env.ALLOW_MASS_CHANGE === "true" },
  freshStart: process.env.FRESH_START === "true",
  run: process.env.GITHUB_RUN_ID,
});
const bundle = await sign(Buffer.from(canonicalJson(index)));
writeFileSync(outPath, JSON.stringify({ index, bundle }));
