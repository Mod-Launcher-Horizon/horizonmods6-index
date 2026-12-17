// Builds the next index payload from the gateway's state and the previous signed index, with the guards from
// index-signing §4. Pure: downloads are passed in as a function, so the guards are tested without a network.
import type { FileHash, IndexMod, IndexPayload, Release, Revoked } from "./canon.js";

export type StateRelease = {
  rev: string; channel: string; builds: string[]; archive: { sha256: string; size: number; at: string }; files: { path: string; size: number }[];
  review: Release["review"]; revoked: Revoked; withdrawn?: boolean;
};
export type State = { mods: { ident: string; revoked: Revoked; releases: StateRelease[] }[] };
export type Fetched = { archive: { sha256: string; size: number }; files: FileHash[]; checksPassed: boolean; why?: string };
export type Limits = { maxNewRevocations: number; maxNewReleases: number; allowMassChange: boolean };
export const DEFAULT_LIMITS: Limits = { maxNewRevocations: 5, maxNewReleases: 20, allowMassChange: false };
export const LIFETIME_DAYS = 14;

export class GuardError extends Error {}

const key = (ident: string, rev: string) => `${ident}@${rev}`;
const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");

export async function buildIndex(opts: {
  previous: IndexPayload | null; state: State; now: Date; run: string; repo: string;
  fetch: (r: StateRelease, ident: string) => Promise<Fetched>; limits?: Limits;
}): Promise<{ payload: IndexPayload; added: string[]; revoked: string[]; refused: string[] }> {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const prev = new Map<string, Release>();
  const prevModRevoked = new Map<string, Revoked>();
  for (const m of opts.previous?.mods ?? []) {
    prevModRevoked.set(m.ident, m.revoked);
    for (const r of m.releases) prev.set(key(m.ident, r.rev), r);
  }
  const seen = new Set<string>();
  const added: string[] = [], revoked: string[] = [], refused: string[] = [];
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
        // Revocation is one-way: once signed as revoked, it stays revoked.
        releases.push({ ...old, revoked: old.revoked ?? s.revoked, withdrawn: !!s.withdrawn });
        continue;
      }
      if (s.revoked) continue; // revoked before it was ever signed: nothing to disable on any machine
      if (!s.review) { refused.push(`${k}: no approval recorded`); continue; }
      const got = await opts.fetch(s, m.ident);
      if (got.archive.sha256 !== s.archive.sha256 || got.archive.size !== s.archive.size) { refused.push(`${k}: downloaded archive differs from the one reviewed`); continue; }
      if (!got.checksPassed) { refused.push(`${k}: checks failed again${got.why ? ` (${got.why})` : ""}`); continue; }
      releases.push({ rev: s.rev, channel: s.channel, builds: s.builds, archive: s.archive, files: got.files, review: s.review, revoked: null, authorSig: null, withdrawn: !!s.withdrawn });
      added.push(k);
    }
    if (releases.length || m.revoked) mods.push({ ident: m.ident, revoked: prevModRevoked.get(m.ident) ?? m.revoked, releases });
  }

  // Guard 2: entries never disappear (revoked ones included).
  const missing = [...prev.keys()].filter((k) => !seen.has(k));
  if (missing.length) throw new GuardError(`entries missing from the gateway's state: ${missing.slice(0, 5).join(", ")}${missing.length > 5 ? ", ..." : ""}`);
  // Guard 3: no mass change without a manual run.
  if (!limits.allowMassChange && revoked.length > limits.maxNewRevocations) throw new GuardError(`${revoked.length} new revocations in one run (limit ${limits.maxNewRevocations})`);
  if (!limits.allowMassChange && added.length > limits.maxNewReleases) throw new GuardError(`${added.length} new releases in one run (limit ${limits.maxNewReleases})`);

  mods.sort((a, b) => (a.ident < b.ident ? -1 : 1));
  const issued = opts.now;
  const payload: IndexPayload = {
    kind: "horizon.index", schema: 1, seq: (opts.previous?.seq ?? 0) + 1,
    issuedAt: iso(issued), expiresAt: iso(new Date(issued.getTime() + LIFETIME_DAYS * 86_400_000)),
    source: { repo: opts.repo, run: opts.run }, mods,
  };
  return { payload, added, revoked, refused };
}
