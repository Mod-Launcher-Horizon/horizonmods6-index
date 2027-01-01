// sign-index.yml, state job, and again in the sign job, which takes only the payload and the file hashes from other jobs, each
// checked against its job's digest: reads what the next index is built from, and nothing untrusted. The previous index comes from the
// gateway, which keeps the newest one it accepted (and refuses any seq that does not go up), not from the published branch,
// which any writer could change. That branch only tells whether the gateway's is an old one. No index at all is an error, unless a maintainer asked for a fresh start.
// Usage: tsx scripts/fetch-state.ts previous.json state.json
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { type Envelope, type IndexPayload, verifyEnvelope } from "./lib/canon.js";
import { signReport } from "./lib/build.js";
import { askAgain, gatewayJson, notOk } from "./lib/gateway.js";
import { stop } from "./lib/stop.js";
import { caughtUp, checkNotRolledBack } from "./lib/successor.js";

const [, , prevPath = "previous.json", statePath = "state.json"] = process.argv;
const base = process.env.GATEWAY?.replace(/\/$/, "");
if (!base) throw new Error("GATEWAY is not set");
const keys = JSON.parse(readFileSync("keys/index-public.json", "utf8")) as Record<string, string>;
/** The index on the published branch, or null when there is no such branch yet. */
async function publishedIndex(): Promise<IndexPayload | null> {
  const git = (...args: string[]) => execFileSync("git", args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
  if (!git("ls-remote", "--heads", "origin", "published").trim()) return null;
  git("fetch", "--quiet", "--depth=1", "origin", "published");
  const published = JSON.parse(git("show", "FETCH_HEAD:index.json")) as Envelope;
  if (!(await verifyEnvelope(published, keys))) throw new Error("the index on the published branch does not verify: stop and investigate");
  return published.index;
}
/** What the gateway serves now, or the status it answered with instead. */
async function served(): Promise<{ text: string; index: IndexPayload } | number> {
  const answer = await askAgain(async (init) => {
    const res = await fetch(`${base}/v1/index`, { ...init, headers: { "cache-control": "no-cache" } });
    const text = await res.text();
    if (res.ok) return { text, held: JSON.parse(text) as Envelope };
    const none = res.status === 503 && text.includes("index_off"); // it holds no index, which is an answer
    if (!none && (res.status === 429 || res.status >= 500)) throw notOk(res.status, `the gateway's index could not be read (${res.status})`);
    return res.status;
  });
  if (typeof answer === "number") return answer;
  const { text, held } = answer;
  if (!(await verifyEnvelope(held, keys))) throw new Error("the gateway's signed index does not verify: stop and investigate");
  return { text, index: held.index };
}
const first = await served();
if (typeof first !== "number") {
  const published = await publishedIndex();
  const held = published ? await caughtUp(first, published, async () => { const now = await served(); return typeof now === "number" ? first : now; }) : first;
  try { if (published) checkNotRolledBack(held.index, published); } catch (e) { stop(e, signReport); }
  writeFileSync(prevPath, held.text);
} else if (first === 503 && process.env.FRESH_START === "true") {
  // Launchers refuse a number lower than one they have seen, so a fresh start goes on from the published one.
  writeFileSync(prevPath, JSON.stringify({ startAfter: (await publishedIndex())?.seq ?? 0 }));
} else {
  throw new Error(`the previous index could not be read (${first}); a first index needs a maintainer's run with fresh_start`);
}
writeFileSync(statePath, JSON.stringify(await gatewayJson("/index-state")));
