// check-release.yml, last step: merge the attestation and antivirus results into report.json and send it to the gateway.
// The report comes from the job that handled the untrusted pack, so it is unpacked into in/, away from the code.
// Usage: tsx scripts/post-report.ts <attestation: ok|failed|none|error> <clamav: clean|found|error> <yara: ok|error>
import { readFileSync } from "node:fs";
import { gateway } from "./lib/gateway.js";
import { fitReport } from "./lib/report.js";

const [, , attestation = "error", clamav = "error", yara = "error"] = process.argv;
const versionId = process.env.VERSION_ID!;
// The run's nonce and the pack it checked: the gateway takes a report only from the run it started last, about that pack.
const run = { nonce: process.env.NONCE || undefined, sha256: process.env.SHA256 };
const runUrl = `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}`;
let report: { errors: unknown[]; flags: unknown[]; files?: unknown[] } & Record<string, unknown>;
try {
  report = JSON.parse(readFileSync("in/report.json", "utf8"));
} catch {
  // The check step crashed before it wrote a report: tell the gateway, so Staff can re-run.
  await gateway(`/checks/${versionId}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ status: "error", runUrl, ...run, report: { errors: [], flags: [] } }) });
  process.exit(0);
}
if (attestation === "failed") report.errors.push({ code: "attestation", message: "a build output's GitHub attestation did not verify" });
// Anything but a clear answer (the step crashed or never ran) is not a pass.
if (attestation !== "ok" && attestation !== "none" && attestation !== "failed") report.errors.push({ code: "attestation_unchecked", message: "the build attestations could not be checked; re-run the check" });
if (clamav === "found") report.errors.push({ code: "antivirus", message: "ClamAV detected something in the pack" });
if (clamav === "error") report.flags.push({ code: "antivirus_unavailable", message: "the ClamAV scan did not run; scan by hand" });
if (yara !== "ok") report.flags.push({ code: "yara_unavailable", message: "the YARA rules did not run" });
const status = report.errors.length ? "failed" : "passed";
const body = JSON.stringify({ status, runUrl, ...run, report: fitReport(report) });
await gateway(`/checks/${versionId}`, { method: "POST", headers: { "content-type": "application/json" }, body });
console.log(`reported ${status}`);
