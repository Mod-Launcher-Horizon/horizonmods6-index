// The automatic release checks (pack-manifest-v2 §2.4 and §3), run on a downloaded, hashed pack. Errors fail the release;
// flags go to the reviewer's checklist. check-release.ts runs them on publish, build-index.ts again before signing.
import { checkPack, isSafeRelPath } from "@horizon/contracts";
import { createHash } from "node:crypto";
import type { Hashed } from "./archive.js";

export type Finding = { code: string; message: string; path?: string };
export type CheckResult = { errors: Finding[]; flags: Finding[]; attest: { file: string; sha256: string; workflow: string; repo: string }[] };

const CODE_EXT = /\.(dll|asi|exe|sys|scr|com|bat|cmd|ps1|vbs)$/i;

export function runChecks(pack: Hashed, expect: { ident: string; rev: string }): CheckResult {
  const errors: Finding[] = [], flags: Finding[] = [], attest: CheckResult["attest"] = [];
  for (const f of pack.files) if (!isSafeRelPath(f.path)) errors.push({ code: "unsafe_path", message: "unsafe file name", path: f.path });
  const raw = pack.entries["pack.json"];
  if (!raw) return { errors: [...errors, { code: "no_manifest", message: "pack.json is missing" }], flags, attest };
  let json: unknown;
  try {
    json = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return { errors: [...errors, { code: "bad_manifest", message: "pack.json is not JSON" }], flags, attest };
  }
  const r = checkPack(json);
  if (!r.ok) {
    for (const i of r.issues) (i.severity === "review" ? flags : errors).push({ code: i.code, message: i.message, path: i.path });
    return { errors, flags, attest };
  }
  for (const i of r.review) flags.push({ code: i.code, message: i.message, path: i.path });
  const m = r.manifest;
  if (m.ident !== expect.ident || m.rev !== expect.rev) errors.push({ code: "ident_mismatch", message: `pack says ${m.ident}@${m.rev}, the release is ${expect.ident}@${expect.rev}` });

  const has = new Set(pack.files.map((f) => f.path));
  const code = new Set([...m.entry.map((e) => e.file), ...(m.launch ? [m.launch.exe] : [])]);
  for (const f of pack.files) {
    if (CODE_EXT.test(f.path) && !code.has(f.path)) errors.push({ code: "unlisted_code", message: "a program or library that is not an entry or the launch program", path: f.path });
  }
  for (const c of code) if (!has.has(c)) errors.push({ code: "entry_missing", message: "listed in pack.json but not in the archive", path: c });
  if (m.licenceFile && !has.has(m.licenceFile)) errors.push({ code: "licence_file_missing", message: "licenceFile is not in the archive", path: m.licenceFile });
  for (const [i, reuse] of (m.reuses ?? []).entries()) {
    for (const f of reuse.files ?? []) if (!has.has(f)) errors.push({ code: "reuse_file_missing", message: `reuses.${i} lists a file that is not in the archive`, path: f });
  }

  if (m.schema !== 2) {
    if (code.size > 0) flags.push({ code: "no_source_v1", message: "a schema 1 pack with code: no source or build record; review the binaries with extra care" });
    return { errors, flags, attest };
  }
  const build = m.source?.build;
  for (const o of build?.outputs ?? []) {
    const f = pack.files.find((x) => x.path === o.file);
    if (!f) errors.push({ code: "output_missing", message: "a build output is not in the archive", path: o.file });
    else if (f.sha256 !== o.sha256) errors.push({ code: "output_hash", message: "the file differs from the build output's sha256", path: o.file });
    else if (build?.attestation === "github" && m.source) {
      // These go to `gh attestation verify` on the runner: only a plain GitHub repository and workflow file name.
      if (!/^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(m.source.repo) || !/^\.github\/workflows\/[A-Za-z0-9_.-]+\.ya?ml$/.test(build.workflow ?? "")) {
        errors.push({ code: "attestation_source", message: "a GitHub attestation needs source.repo as https://github.com/owner/repo and build.workflow as .github/workflows/<name>.yml", path: o.file });
      } else attest.push({ file: o.file, sha256: o.sha256, workflow: build.workflow!, repo: m.source.repo });
    }
  }
  // Only GitHub attestations are verified here. Anything else (none, or "slsa", which nothing checks yet) is treated alike:
  // a reviewer rebuilds it and compares the hashes.
  if (build && build.attestation !== "github") flags.push({ code: "needs_rebuild", message: build.attestation ? `a "${build.attestation}" attestation is not verified here: a reviewer rebuilds it and compares the hashes` : "reproducible build without an attestation: a reviewer rebuilds it and compares the hashes" });
  return { errors, flags, attest };
}

export const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
