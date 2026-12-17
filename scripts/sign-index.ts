// sign-index.yml, sign job: the only step that sees INDEX_SIGNING_KEY. Reads nothing untrusted but the payload it checks.
// Usage: tsx scripts/sign-index.ts payload.json index.json
import { readFileSync, writeFileSync } from "node:fs";
import { signCanonical } from "./lib/canon.js";

const [, , inPath = "payload.json", outPath = "index.json"] = process.argv;
const index = JSON.parse(readFileSync(inPath, "utf8"));
if (index.kind !== "horizon.index" || index.schema !== 1 || !Number.isSafeInteger(index.seq)) throw new Error("not an index payload");
const key = process.env.INDEX_SIGNING_KEY, keyId = process.env.INDEX_KEY_ID;
if (!key || !keyId) throw new Error("signing key missing");
writeFileSync(outPath, JSON.stringify({ index, keyId, signature: await signCanonical(index, key) }));
