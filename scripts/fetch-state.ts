// sign-index.yml, state job, and again in the sign job, which takes only the payload and the file hashes from other jobs, each
// checked against its job's digest: reads what the next index is built from, and nothing untrusted. The previous index comes from the
// gateway, which keeps the newest one it accepted (and refuses any seq that does not go up), not from the published branch,
// which any writer could change. No index at all is an error, unless a maintainer asked for a fresh start.
// Usage: tsx scripts/fetch-state.ts previous.json state.json
import { readFileSync, writeFileSync } from "node:fs";
import { type Envelope, verifyEnvelope } from "./lib/canon.js";
import { gateway } from "./lib/gateway.js";

const [, , prevPath = "previous.json", statePath = "state.json"] = process.argv;
const base = process.env.GATEWAY?.replace(/\/$/, "");
if (!base) throw new Error("GATEWAY is not set");
const res = await fetch(`${base}/v1/index`, { headers: { "cache-control": "no-cache" } });
if (res.ok) {
  const text = await res.text();
  const keys = JSON.parse(readFileSync("keys/index-public.json", "utf8")) as Record<string, string>;
  if (!(await verifyEnvelope(JSON.parse(text) as Envelope, keys))) throw new Error("the gateway's signed index does not verify: stop and investigate");
  writeFileSync(prevPath, text);
} else if (res.status === 503 && process.env.FRESH_START === "true") {
  writeFileSync(prevPath, "{}");
} else {
  throw new Error(`the previous index could not be read (${res.status}); a first index needs a maintainer's run with fresh_start`);
}
writeFileSync(statePath, JSON.stringify(await (await gateway("/index-state")).json()));
