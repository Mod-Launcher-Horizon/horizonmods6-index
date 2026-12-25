// What an entry of the index may look like. The launcher refuses the whole index over one malformed release (hz-index
// verify.rs), and a signed release never changes again, so one bad entry would keep every launcher from every later index.
// The build job leaves such a release out; the sign job refuses the payload.
import { IDENT_RE } from "@horizon/contracts";
import type { FileHash, IndexPayload, Release, Revoked } from "./canon.js";
import type { StateRelease } from "./build.js";

export const REV_RE = /^[0-9A-Za-z.+-]{1,256}$/;
const HEX64 = /^[0-9a-f]{64}$/;
/** The two forms the launcher reads (hz-index time.rs); Date.parse takes many more. */
const UTC = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;
const RUN_URL = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/actions\/runs\/\d+$/;

export const isUtc = (s: unknown): s is string => typeof s === "string" && UTC.test(s) && !Number.isNaN(Date.parse(s));
export const isRunUrl = (s: unknown): s is string => typeof s === "string" && RUN_URL.test(s);
/** The order the launcher wants: by UTF-8 bytes. JavaScript compares UTF-16 units, which puts an emoji before U+FF01. */
export const byPath = (a: { path: string }, b: { path: string }): number => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path));

const isSize = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 0;
const isText = (s: unknown) => typeof s === "string";
/** An object with exactly these fields. The launcher skips fields it does not know, but it knows some that nothing here writes. */
function fields(o: unknown, must: string[], may: string[] = []): o is Record<string, unknown> {
  if (typeof o !== "object" || o === null || Array.isArray(o)) return false;
  const has = Object.keys(o);
  return must.every((k) => has.includes(k)) && has.every((k) => must.includes(k) || may.includes(k));
}
const isRevocation = (r: unknown) => r === null || (fields(r, ["at", "reason"], ["ref"]) && isText(r.at) && isText(r.reason) && (r.ref === undefined || r.ref === null || isText(r.ref)));

/** Only the fields an index has. One the gateway adds one day must not stop every run, urgent revocations included. */
export const revocationOf = (r: Revoked): Revoked => (r ? { at: r.at, reason: r.reason, ...(r.ref == null ? {} : { ref: r.ref }) } : null);
export const archiveOf = (a: Release["archive"]): Release["archive"] => ({ sha256: a.sha256, size: a.size, at: a.at });

/** What is wrong with a release, in words of our own: nothing of its content, which may be hostile. Null: nothing. */
export function releaseProblem(r: Release): string | null {
  if (!fields(r, ["rev", "channel", "builds", "archive", "files", "review", "revoked", "authorSig"], ["withdrawn", "allFiles"])) return "unknown or missing fields";
  if (!isText(r.rev) || !REV_RE.test(r.rev)) return "an invalid name";
  if (!isText(r.channel) || !Array.isArray(r.builds) || !r.builds.every(isText)) return "an invalid channel or builds";
  if (!fields(r.archive, ["sha256", "size", "at"]) || !HEX64.test(String(r.archive.sha256)) || !isText(r.archive.sha256) || !isSize(r.archive.size) || !isText(r.archive.at)) return "an invalid archive";
  if (!Array.isArray(r.files) || (!r.files.length && r.allFiles === undefined)) return "no list of files";
  if (r.allFiles !== undefined && (!fields(r.allFiles, ["count", "sha256"]) || !isText(r.allFiles.sha256) || !HEX64.test(r.allFiles.sha256) || !isSize(r.allFiles.count) || r.allFiles.count < r.files.length)) return "an invalid hash over its files";
  for (const f of r.files) if (!fields(f, ["path", "sha256", "size"]) || !isText(f.path) || !f.path || !isText(f.sha256) || !HEX64.test(f.sha256) || !isSize(f.size)) return "an invalid file entry";
  if (r.files.some((f, i) => i > 0 && byPath(r.files[i - 1]!, f) >= 0)) return "files that are not in order, or repeat";
  if (r.review !== null && (!fields(r.review, ["approvedBy", "approvedAt", "checkRun"]) || !(r.review.approvedBy === null || isText(r.review.approvedBy)) || !isText(r.review.approvedAt) || !(r.review.checkRun === null || isRunUrl(r.review.checkRun)))) return "an invalid review";
  if (!isRevocation(r.revoked)) return "an invalid revocation";
  if (r.authorSig !== null) return "an author signature, which nothing makes yet";
  if (r.withdrawn !== undefined && typeof r.withdrawn !== "boolean") return "an invalid withdrawn mark";
  return null;
}

/** Whether these are the files the gateway took in and people reviewed: the same names with the same sizes. */
export function sameFiles(files: FileHash[], reported: StateRelease["files"]): boolean {
  const sizes = new Map(reported.map((f) => [f.path, f.size]));
  return sizes.size === reported.length && files.length === reported.length && files.every((f) => sizes.get(f.path) === f.size);
}

/** What is wrong with a payload, naming entries only once their names are known to be names. Null: nothing. */
export function payloadProblem(p: IndexPayload): string | null {
  if (!fields(p, ["kind", "schema", "seq", "issuedAt", "expiresAt", "source", "mods"]) || !fields(p.source, ["repo", "run"]) || !isText(p.source.repo) || !isText(p.source.run) || !Array.isArray(p.mods)) return "not an index payload";
  if (!isUtc(p.issuedAt) || !isUtc(p.expiresAt)) return "issuedAt and expiresAt must be UTC timestamps";
  for (const [i, m] of p.mods.entries()) {
    if (!isText(m?.ident) || !IDENT_RE.test(m.ident)) return `mod ${i + 1} of the payload has an invalid name`;
    if (!fields(m, ["ident", "revoked", "releases"], ["adult"]) || !(m.adult === undefined || m.adult === true) || !isRevocation(m.revoked) || !Array.isArray(m.releases)) return `${m.ident} has unknown, missing or invalid fields`;
    for (const [j, r] of m.releases.entries()) {
      const problem = releaseProblem(r);
      if (problem) return `release ${j + 1} of ${m.ident} has ${problem}`;
    }
  }
  return null;
}
