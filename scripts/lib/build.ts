// Builds the next index payload from the gateway's state and the previous signed index, with the guards from
// index-signing §4. Pure: downloads are passed in as a function, so the guards are tested without a network.
import { createHash } from "node:crypto";
import { canonicalJson } from "./canon.js";
import type { FileHash, FileList, IndexMod, IndexPayload, Release, Revoked } from "./canon.js";

/** A revocation the gateway lifted: one admin asked, a second admin approved. */
export type Overturned = { at: string; askedBy: string; approvedBy: string } | null;
export type StateRelease = {
  rev: string; channel: string; builds: string[]; archive: { sha256: string; size: number; at: string }; files: { path: string; size: number }[];
  review: Release["review"]; revoked: Revoked; withdrawn?: boolean; overturned?: Overturned;
};
export type State = { mods: { ident: string; revoked: Revoked; overturned?: Overturned; releases: StateRelease[] }[] };
export type Fetched = { archive: { sha256: string; size: number }; files: FileHash[]; checksPassed: boolean; why?: string };
export type Limits = { maxNewRevocations: number; maxNewReleases: number; maxLifted?: number; allowMassChange: boolean };
export const DEFAULT_LIMITS: Limits = { maxNewRevocations: 5, maxNewReleases: 20, maxLifted: 5, allowMassChange: false };
export const LIFETIME_DAYS = 14;

/** Releases with more files than this are listed by one hash: every launcher downloads the whole index, and entries never leave it. */
export const MANY_FILES = 100;

export class GuardError extends Error {}

/** What the launcher treats as code by its name (is_native_code in its core/index.rs); it looks these up one by one. */
const isCode = (path: string) => /\.(dll|asi|exe)$/i.test(path);

export function listSha256(files: FileHash[]): string {
  const sorted = files.map(({ path, sha256, size }) => ({ path, sha256, size })).sort((a, b) => Buffer.compare(Buffer.from(a.path), Buffer.from(b.path)));
  return createHash("sha256").update(canonicalJson(sorted)).digest("hex");
}

/** How a new release lists its files: each one, or with many its code and one hash over all of them. */
export function listed(files: FileHash[]): { files: FileHash[]; allFiles?: FileList } {
  return files.length <= MANY_FILES ? { files } : { files: files.filter((f) => isCode(f.path)), allFiles: { count: files.length, sha256: listSha256(files) } };
}

const key = (ident: string, rev: string) => `${ident}@${rev}`;
const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
/**
 * A signed revocation is lifted only when the gateway no longer reports it and reports instead an overturn that two different
 * admins agreed on (one asked, another approved) and that is newer than the revocation being lifted. The gateway merely
 * forgetting a revocation changes nothing, and an overturn older than the revocation (a stale decision left from an earlier
 * round) cannot lift a later revocation: that would need a fresh two-admin decision.
 */
const liftable = (now: Revoked, o: Overturned | undefined, signed: Revoked) =>
  !now && !!o && !!o.askedBy && !!o.approvedBy && o.askedBy !== o.approvedBy && (!signed || Date.parse(o.at) > Date.parse(signed.at));

export async function buildIndex(opts: {
  previous: IndexPayload | null; state: State; now: Date; run: string; repo: string;
  fetch: (r: StateRelease, ident: string) => Promise<Fetched>; limits?: Limits;
}): Promise<{ payload: IndexPayload; added: string[]; revoked: string[]; lifted: string[]; refused: string[] }> {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const prev = new Map<string, Release>();
  const prevModRevoked = new Map<string, Revoked>();
  for (const m of opts.previous?.mods ?? []) {
    prevModRevoked.set(m.ident, m.revoked);
    for (const r of m.releases) prev.set(key(m.ident, r.rev), r);
  }
  const seen = new Set<string>();
  const added: string[] = [], revoked: string[] = [], lifted: string[] = [], refused: string[] = [];
  const mods: IndexMod[] = [];

  for (const m of opts.state.mods) {
    // A mod-level revocation counts as one (an emergency revocation of a mod must go through at once).
    if (m.revoked && !prevModRevoked.get(m.ident)) revoked.push(m.ident);
    const releases: Release[] = [];
    for (const s of m.releases) {
      const k = key(m.ident, s.rev);
      seen.add(k);
      const old = prev.get(k);
      if (old) {
        // Guard 1: signed data never changes. Hashes and location come from the previous signed index, never the gateway.
        if (old.archive.sha256 !== s.archive.sha256 || old.archive.size !== s.archive.size) throw new GuardError(`${k}: the gateway reports a different archive than the signed one`);
        if (s.revoked && !old.revoked) revoked.push(k);
        // Once signed as revoked, it stays revoked, unless two admins overturned the revocation.
        const lift = !!old.revoked && liftable(s.revoked, s.overturned, old.revoked);
        if (lift) lifted.push(k);
        releases.push({ ...old, revoked: lift ? null : old.revoked ?? s.revoked, withdrawn: !!s.withdrawn });
        continue;
      }
      if (s.revoked) continue; // revoked before it was ever signed: nothing to disable on any machine
      if (!s.review) { refused.push(`${k}: no approval recorded`); continue; }
      const got = await opts.fetch(s, m.ident);
      if (got.archive.sha256 !== s.archive.sha256 || got.archive.size !== s.archive.size) { refused.push(`${k}: downloaded archive differs from the one reviewed`); continue; }
      if (!got.checksPassed) { refused.push(`${k}: checks failed again${got.why ? ` (${got.why})` : ""}`); continue; }
      releases.push({ rev: s.rev, channel: s.channel, builds: s.builds, archive: s.archive, ...listed(got.files), review: s.review, revoked: null, authorSig: null, withdrawn: !!s.withdrawn });
      added.push(k);
    }
    const before = prevModRevoked.get(m.ident) ?? null;
    const liftMod = !!before && liftable(m.revoked, m.overturned, before);
    if (liftMod) lifted.push(m.ident);
    if (releases.length || m.revoked || (before && !liftMod)) mods.push({ ident: m.ident, revoked: liftMod ? null : before ?? m.revoked, releases });
  }

  // Guard 2: entries never disappear (revoked ones included).
  const missing = [...prev.keys()].filter((k) => !seen.has(k));
  if (missing.length) throw new GuardError(`entries missing from the gateway's state: ${missing.slice(0, 5).join(", ")}${missing.length > 5 ? ", ..." : ""}`);
  // Guard 3: no mass change without a manual run.
  if (!limits.allowMassChange && revoked.length > limits.maxNewRevocations) throw new GuardError(`${revoked.length} new revocations in one run (limit ${limits.maxNewRevocations})`);
  const maxLifted = limits.maxLifted ?? DEFAULT_LIMITS.maxLifted!;
  if (!limits.allowMassChange && lifted.length > maxLifted) throw new GuardError(`${lifted.length} revocations lifted in one run (limit ${maxLifted})`);
  if (!limits.allowMassChange && added.length > limits.maxNewReleases) throw new GuardError(`${added.length} new releases in one run (limit ${limits.maxNewReleases})`);

  mods.sort((a, b) => (a.ident < b.ident ? -1 : 1));
  const issued = opts.now;
  const payload: IndexPayload = {
    kind: "horizon.index", schema: 1, seq: (opts.previous?.seq ?? 0) + 1,
    issuedAt: iso(issued), expiresAt: iso(new Date(issued.getTime() + LIFETIME_DAYS * 86_400_000)),
    source: { repo: opts.repo, run: opts.run }, mods,
  };
  return { payload, added, revoked, lifted, refused };
}
