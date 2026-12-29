// rescan.yml, scan job: downloads every release the published index still offers or leaves installed, and scans it again
// with today's ClamAV signatures and rules. Handles untrusted packs; no token.
// Usage: tsx scripts/rescan.ts <index.json> <findings.json>
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { download } from "./lib/archive.js";
import { type Envelope, verifyEnvelope } from "./lib/canon.js";
import { sha256 } from "./lib/checks.js";
import { escape } from "./lib/stop.js";
import { releasesToScan } from "./lib/rescan.js";
import { yaraMatches } from "./lib/yara.js";

const [, , indexPath = "index.json", outPath = "findings.json"] = process.argv;
const here = import.meta.dirname;
const found: { ident: string; rev: string; by: "clamav" | "yara"; detail: string }[] = [];
const unread: string[] = [];
// Only what sign-index signed: whoever could write the branch must not be able to drop releases from the scan.
const published = JSON.parse(readFileSync(indexPath, "utf8")) as Envelope;
if (!(await verifyEnvelope(published))) throw new Error("the index on the published branch does not verify: stop and investigate");
const all = releasesToScan(published);
// A different start each day: should a run ever be cut off, the same releases are not left out every time.
const start = all.length > 0 ? Math.floor(Date.now() / 86_400_000) % all.length : 0;
const todo = [...all.slice(start), ...all.slice(0, start)];
// Written as it goes, so a run that is cut off still reports what it had found, and what it never reached.
let done = 0;
const save = () => writeFileSync(outPath, JSON.stringify({ found, unread: [...unread, ...todo.slice(done).map((r) => `${r.ident}@${r.rev}: not reached`)], scanned: done }));
save();
// Leave room inside the job's time limit for the upload.
const until = Date.now() + 280 * 60_000;

for (const r of todo) {
  if (Date.now() > until) break;
  const name = `${r.ident}@${r.rev}`;
  const dir = mkdtempSync(join(tmpdir(), "rescan-"));
  try {
    const bytes = await download(r.at);
    if (sha256(bytes) !== r.sha256) throw new Error("the file at the pinned commit is not the signed one");
    const pack = join(dir, "pack.hzpack"), files = join(dir, "files");
    writeFileSync(pack, bytes);
    execFileSync("unzip", ["-q", pack, "-d", files]);
    execFileSync("chmod", ["-R", "u+rwX", files]);
    const run = spawnSync("bash", [join(here, "clamav.sh"), files], { encoding: "utf8", maxBuffer: 1 << 24 });
    const clam = run.status === 0 ? run.stdout.trim() : "error";
    // clamav.sh says on stderr which file and which signature
    const hits = (run.stderr ?? "").split("\n").filter((l) => l.endsWith(" FOUND")).map((l) => l.replaceAll(`${files}/`, ""));
    for (const hit of hits.slice(0, 20)) console.log(escape(`${name}: ${hit}`));
    if (clam === "found") found.push({ ident: r.ident, rev: r.rev, by: "clamav", detail: hits.join("; ").slice(0, 400) || "ClamAV detected something" });
    else if (clam !== "clean") unread.push(`${name}: ClamAV did not read all of it`);
    const rules = [...new Set(yaraMatches(execFileSync("bash", [join(here, "yara.sh"), files], { encoding: "utf8", maxBuffer: 1 << 24 }), files).map((m) => m.rule))];
    if (rules.length > 0) found.push({ ident: r.ident, rev: r.rev, by: "yara", detail: rules.join(", ").slice(0, 400) });
  } catch (e) {
    unread.push(`${name}: ${(e as Error).message.slice(0, 200)}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    done++;
    save();
  }
}
for (const f of found) console.log(`::error::${escape(`${f.by} found something in ${f.ident}@${f.rev}: ${f.detail}`)}`);
for (const u of unread) console.log(`::warning::${escape(`not scanned: ${u}`)}`);
console.log(`${done} of ${todo.length} releases, ${found.length} findings, ${unread.length} not scanned`);
