// The automatic release checks (pack-manifest-v2 §2.4 and §3), run on a downloaded, hashed pack. Errors fail the release;
// flags go to the reviewer's checklist. check-release.ts runs them on publish, build-index.ts again before signing.
import { DEST_ROOT, checkPack, isSafeRelPath } from "@horizon/contracts";
import { createHash } from "node:crypto";
import type { Hashed } from "./archive.js";
import { launcherTakes } from "./zip-names.js";

export type Finding = { code: string; message: string; path?: string };
export type CheckResult = { errors: Finding[]; flags: Finding[]; attest: { file: string; sha256: string; workflow: string; repo: string; commit: string }[] };

/** What Windows or Linux runs, installs or loads, by name; `libx.so.1` is a library too. The same list as in the gateway (policy.ts) and the launcher (core/index.rs). */
export const CODE_EXT = /\.(dll|asi|exe|com|scr|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|lnk|reg|jar|cpl|sys|py|pyw|so|sh|run|appimage|desktop|appx|msix)$|\.so(\.\d+)+$/i;

/** What no pack may hold, listed or not: programs and scripts that run on their own, and files Windows reads by itself when their folder is opened. The same list as in the gateway (policy.ts). */
const BLOCKED = /\.(exe|com|scr|pif|bat|cmd|ps1|psm1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|lnk|reg|jar|cpl|sys|py|pyw|sh|run|appimage|desktop|appx|msix|url|scf|library-ms|search-ms|searchconnector-ms|theme|settingcontent-ms|chm|msc|application|appref-ms)$|(^|\/)desktop\.ini$/i;

/** A Windows or Linux program by its first bytes, whatever it is called. */
export function isProgram(b: Uint8Array): boolean {
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return true; // ELF
  if (b[0] !== 0x4d || b[1] !== 0x5a || b.length < 0x40) return false; // "MZ" alone can begin any data
  const pe = new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(0x3c, true);
  return pe + 4 <= b.length && b[pe] === 0x50 && b[pe + 1] === 0x45 && b[pe + 2] === 0 && b[pe + 3] === 0;
}

export function runChecks(pack: Hashed, expect: { ident: string; rev: string }): CheckResult {
  const errors: Finding[] = [], flags: Finding[] = [], attest: CheckResult["attest"] = [];
  errors.push(...pack.nameProblems);
  const named = new Set(pack.nameProblems.map((p) => p.path));
  for (const f of pack.files) if (!isSafeRelPath(f.path) && !named.has(f.path)) errors.push({ code: "unsafe_path", message: "unsafe file name", path: f.path });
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

  // The launcher refuses the whole pack over one of these; the shared rules (checkPack) let a few rare ones through.
  const listed = [...m.place.flatMap((p) => [p.src, ...(p.dest === null ? [] : [p.dest.slice(DEST_ROOT.length)])]), ...m.entry.map((e) => e.file), ...(m.launch ? [m.launch.exe] : [])];
  for (const path of new Set(listed)) if (path && !launcherTakes(path)) errors.push({ code: "unsafe_path", message: "pack.json names a path the launcher cannot install", path });

  const has = new Set(pack.files.map((f) => f.path));
  const code = new Set([...m.entry.map((e) => e.file), ...(m.launch ? [m.launch.exe] : [])]);
  // the program to launch may be an .exe
  const blocked = (src: string, name: string) => BLOCKED.test(name) && !(src === m.launch?.exe && /\.exe$/i.test(name));
  for (const f of pack.files) {
    const bytes = Object.hasOwn(pack.entries, f.path) ? pack.entries[f.path] : undefined;
    if ((CODE_EXT.test(f.path) || (bytes && isProgram(bytes))) && !code.has(f.path)) errors.push({ code: "unlisted_code", message: "a program or library that is not an entry or the launch program", path: f.path });
    else if (blocked(f.path, f.path)) errors.push({ code: "blocked_type", message: "a type of file that is not allowed in packs", path: f.path });
  }
  // "data.bin" installed as "x.so" is code once it is there.
  for (const p of m.place) if (p.dest !== null && CODE_EXT.test(p.dest) && !code.has(p.src)) errors.push({ code: "unlisted_code", message: "installed under the name of a program or library, but not an entry or the launch program", path: p.src });
    else if (p.dest !== null && blocked(p.src, p.dest)) errors.push({ code: "blocked_type", message: "installed as a type of file that is not allowed in packs", path: p.src });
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
      } else attest.push({ file: o.file, sha256: o.sha256, workflow: build.workflow!, repo: m.source.repo, commit: m.source.commit });
    }
  }
  // Only GitHub attestations are verified here. Anything else (none, or "slsa", which nothing checks yet) is treated alike:
  // a reviewer rebuilds it and compares the hashes.
  if (build && build.attestation !== "github") flags.push({ code: "needs_rebuild", message: build.attestation ? `a "${build.attestation}" attestation is not verified here: a reviewer rebuilds it and compares the hashes` : "reproducible build without an attestation: a reviewer rebuilds it and compares the hashes" });
  return { errors, flags, attest };
}

export const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
