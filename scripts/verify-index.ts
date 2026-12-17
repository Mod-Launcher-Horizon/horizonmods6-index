// Verifies a signed index against keys/index-public.json, as the launcher does. Usage: tsx scripts/verify-index.ts index.json
import { readFileSync } from "node:fs";
import { type Envelope, verifyEnvelope } from "./lib/canon.js";

const [, , path = "index.json"] = process.argv;
const env = JSON.parse(readFileSync(path, "utf8")) as Envelope;
const keys = JSON.parse(readFileSync("keys/index-public.json", "utf8")) as Record<string, string>;
if (!(await verifyEnvelope(env, keys))) {
  console.error(`${path} does not verify with keys/index-public.json`);
  process.exit(1);
}
console.log(`${path}: seq ${env.index.seq}, key ${env.keyId}, verified`);
