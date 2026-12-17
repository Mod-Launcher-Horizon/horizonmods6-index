// sign-index.yml, sign job: signs keyless. No key exists: Sigstore issues a short-lived certificate for this workflow's
// own identity (sign-index.yml on main; the job needs `permissions: id-token: write`) and records the signature in the
// public Rekor log. Reads nothing untrusted but the payload it checks.
// Usage: tsx scripts/sign-index.ts payload.json index.json
import { readFileSync, writeFileSync } from "node:fs";
import { sign } from "sigstore";
import { canonicalJson } from "./lib/canon.js";

const [, , inPath = "payload.json", outPath = "index.json"] = process.argv;
const index = JSON.parse(readFileSync(inPath, "utf8"));
if (index.kind !== "horizon.index" || index.schema !== 1 || !Number.isSafeInteger(index.seq)) throw new Error("not an index payload");
const bundle = await sign(Buffer.from(canonicalJson(index)));
writeFileSync(outPath, JSON.stringify({ index, bundle }));
