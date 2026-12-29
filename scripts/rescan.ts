// rescan.yml, scan job: downloads every release the published index still offers or leaves installed, and scans it again
// with today's ClamAV signatures and rules. Handles untrusted packs; no token.
// Usage: tsx scripts/rescan.ts <index.json> <findings.json>
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { download } from "./lib/archive.js";
import { sha256 } from "./lib/checks.js";
import { escape } from "./lib/stop.js";
import { releasesToScan } from "./lib/rescan.js";
import { yaraMatches } from "./lib/yara.js";

const [, , indexPath = "index.json", outPath = "findings.json"] = process.argv;
const here = import.meta.dirname;
const found: { ident: string; rev: string; by: "clamav" | "yara"; detail: string }[] = [];
const unread: string[] = [];
const todo = releasesToScan(JSON.parse(readFileSync(indexPath, "utf8")));

for (const r of todo) {
  const name = `${r.ident}@${r.rev}`;
  const dir = mkdtempSync(join(tmpdir(), "rescan-"));
  try {
    const bytes = await download(r.at);
    if (sha256(bytes) !== r.sha256) throw new Error("the file at the pinned commit is not the signed one");
    const pack = join(dir, "pack.hzpack"), files = join(dir, "files");
    writeFileSync(pack, bytes);
    execFileSync("unzip", ["-q", pack, "-d", files]);
    const clam = execFileSync("bash", [join(here, "clamav.sh"), files], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 1 << 24 }).trim();
    if (clam === "found") found.push({ ident: r.ident, rev: r.rev, by: "clamav", detail: "ClamAV detected something: see the run's log" });
    else if (clam !== "clean") unread.push(`${name}: ClamAV did not read all of it`);
    const rules = [...new Set(yaraMatches(execFileSync("bash", [join(here, "yara.sh"), files], { encoding: "utf8", maxBuffer: 1 << 24 }), files).map((m) => m.rule))];
    if (rules.length > 0) found.push({ ident: r.ident, rev: r.rev, by: "yara", detail: rules.join(", ").slice(0, 400) });
  } catch (e) {
    unread.push(`${name}: ${(e as Error).message.slice(0, 200)}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
writeFileSync(outPath, JSON.stringify({ found, unread, scanned: todo.length }));
for (const f of found) console.log(`::error::${escape(`${f.by} found something in ${f.ident}@${f.rev}: ${f.detail}`)}`);
for (const u of unread) console.log(`::warning::${escape(`not scanned: ${u}`)}`);
console.log(`${todo.length} releases, ${found.length} findings, ${unread.length} not scanned`);
