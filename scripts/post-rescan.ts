// rescan.yml, report job: tells the gateway what the scan found, and fails the run when a moderator has to look.
// The file comes from the job that handled the untrusted packs, so it is unpacked into in/, away from the code.
// Usage: tsx scripts/post-rescan.ts in/findings.json
import { readFileSync } from "node:fs";
import { gateway } from "./lib/gateway.js";

const [, , path = "in/findings.json"] = process.argv;
const { found, unread } = JSON.parse(readFileSync(path, "utf8")) as { found: unknown[]; unread: unknown[] };
// In small batches: the gateway does a few database and webhook calls for each.
// ten at a time: each finding costs the gateway a few database queries, and a request has a limit on those.
// Sent even with nothing found: what could not be read is told too, and the way to the gateway is tried every day.
for (let i = 0; i === 0 || i < found.length; i += 10) await gateway("/rescan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ found: found.slice(i, i + 10), ...(i === 0 ? { unread: unread.length } : {}) }) });
if (found.length > 0 || unread.length > 0) {
  console.log(`::error::${found.length} findings, ${unread.length} releases not scanned: see the scan job`);
  process.exit(1);
}
console.log("nothing found");
