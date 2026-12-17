// Verifies a signed index as the launcher does: keyless (the sign-index workflow on main), or ed25519 with a key table
// for development lists. Usage: tsx scripts/verify-index.ts index.json [keys.json]
import { existsSync, readFileSync } from "node:fs";
import { type Envelope, SIGNER, verifyEnvelope } from "./lib/canon.js";

const [, , path = "index.json", keysPath = "keys/index-public.json"] = process.argv;
const env = JSON.parse(readFileSync(path, "utf8")) as Envelope;
const keys = existsSync(keysPath) ? (JSON.parse(readFileSync(keysPath, "utf8")) as Record<string, string>) : {};
if (!(await verifyEnvelope(env, keys))) {
  console.error(`${path} does not verify (${"bundle" in env ? `keyless, signer ${SIGNER}` : `key ${env.keyId}`})`);
  process.exit(1);
}
console.log(`${path}: seq ${env.index.seq}, ${"bundle" in env ? "keyless" : `key ${env.keyId}`}, verified`);
