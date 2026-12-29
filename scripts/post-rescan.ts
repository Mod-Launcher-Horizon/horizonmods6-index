// rescan.yml, report job: tells the gateway what the scan found, and fails the run when a moderator has to look.
// The file comes from the job that handled the untrusted packs, so it is unpacked into in/, away from the code.
// Usage: tsx scripts/post-rescan.ts in/findings.json
import { readFileSync } from "node:fs";
import { gateway } from "./lib/gateway.js";

const [, , path = "in/findings.json"] = process.argv;
const { found, unread } = JSON.parse(readFileSync(path, "utf8")) as { found: unknown[]; unread: unknown[] };
if (found.length > 0) await gateway("/rescan", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ found: found.slice(0, 200) }) });
if (found.length > 0 || unread.length > 0) {
  console.log(`::error::${found.length} findings, ${unread.length} releases not scanned: see the scan job`);
  process.exit(1);
}
console.log("nothing found");
