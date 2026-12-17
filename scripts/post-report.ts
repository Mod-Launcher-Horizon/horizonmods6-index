// check-release.yml, last step: merge the attestation and antivirus results into report.json and send it to the gateway.
// Usage: tsx scripts/post-report.ts <attestation: ok|failed|none> <clamav: clean|found|error>
import { readFileSync } from "node:fs";
import { gateway } from "./lib/gateway.js";

const [, , attestation = "none", clamav = "error"] = process.argv;
const versionId = process.env.VERSION_ID!;
const runUrl = `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}`;
let report: { errors: unknown[]; flags: unknown[] } & Record<string, unknown>;
try {
  report = JSON.parse(readFileSync("report.json", "utf8"));
} catch {
  // The check step crashed before it wrote a report: tell the gateway, so Staff can re-run.
  await gateway(`/checks/${versionId}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ status: "error", runUrl, report: { errors: [], flags: [] } }) });
  process.exit(0);
}
if (attestation === "failed") report.errors.push({ code: "attestation", message: "a build output's GitHub attestation did not verify" });
if (clamav === "found") report.errors.push({ code: "antivirus", message: "ClamAV detected something in the pack" });
if (clamav === "error") report.flags.push({ code: "antivirus_unavailable", message: "the ClamAV scan did not run; scan by hand" });
const status = report.errors.length ? "failed" : "passed";
// The gateway keeps reports under 64 KiB; the file list is kept to what fits.
const body = JSON.stringify({ status, runUrl, report: { ...report, files: (report.files as unknown[] | undefined)?.slice(0, 300) } });
await gateway(`/checks/${versionId}`, { method: "POST", headers: { "content-type": "application/json" }, body });
console.log(`reported ${status}`);
