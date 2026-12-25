// Builds the next index payload from the gateway's state and the previous signed index, with the guards from
// index-signing §4. Pure: downloads are passed in as a function, so the guards are tested without a network.
import { createHash } from "node:crypto";
import { type FileHash, type FileList, type IndexMod, type IndexPayload, type Release, type Revoked, canonicalJson } from "./canon.js";
import { CODE_EXT } from "./checks.js";
import { REV_RE, archiveOf, byPath, isRunUrl, releaseProblem, revocationOf, sameFiles } from "./shape.js";

/** A revocation the gateway lifted: one admin asked, a second admin approved. */
export type Overturned = { at: string; askedBy: string; approvedBy: string } | null;
export type StateRelease = {
  rev: string; channel: string; builds: string[]; archive: { sha256: string; size: number; at: string }; files: { path: string; size: number }[];
  review: Release["review"]; revoked: Revoked; withdrawn?: boolean; overturned?: Overturned;
};
export type State = { mods: { ident: string; revoked: Revoked; overturned?: Overturned; adult?: boolean; releases: StateRelease[] }[] };
export type Fetched = { archive: { sha256: string; size: number }; files: FileHash[]; checksPassed: boolean; why?: string; /** Why there is nothing to check: it could not be downloaded or opened. */ unread?: string };
export type Limits = { maxNewRevocations: number; maxNewReleases: number; maxLifted: number; maxMarkChanges: number; allowMassChange: boolean };
export const DEFAULT_LIMITS: Limits = { maxNewRevocations: 5, maxNewReleases: 20, maxLifted: 5, maxMarkChanges: 5, allowMassChange: false };
export const LIFETIME_DAYS = 14;

/** Releases with more files than this are listed by one hash: every launcher downloads the whole index, and entries never leave it. */
export const MANY_FILES = 100;

export class GuardError extends Error {}
/** Guard 3: too much changed in one run. Nothing is wrong with the data as such: a maintainer looks at the list and may let it through. */
export class MassChangeError extends GuardError {
  constructor(readonly what: string, readonly entries: string[], limit: number) { super(`${entries.length} ${what} in one run (limit ${limit})`); }
}

/** What the run's page tells the maintainers when a guard stopped it: until somebody acts, no approval and no revocation reaches players. */
export function guardReport(e: GuardError): { title: string; text: string } {
  const waiting = "Nothing was signed. Until this is solved, no approval and no revocation reaches players, and every later run stops the same way.";
  if (!(e instanceof MassChangeError)) return { title: "The index was not updated: a guard stopped it", text: `${waiting}\n\n${e.message}\n\nThis guard can't be switched off: signed data changed or is missing. Find out why before anything else.` };
  // The names are in a code block: they come from the gateway, and the page renders markdown.
  return {
    title: `The index was not updated: ${e.message}`,
    text: `${waiting}\n\nCheck in the admin panel (History) that people really decided all of these:\n\n\`\`\`text\n${e.entries.map((x) => `- ${shown(x)}\n`).join("")}\`\`\`\n\nIf they did, start sign-index by hand (Actions, sign-index, Run workflow) with allow_mass_change ticked. That works only for the people in the INDEX_MAINTAINERS variable. If they did not, somebody may have taken over the gateway: leave the index as it is.`,
  };
}

/** What the run's page tells the maintainers when the sign job refused, or Sigstore did not sign. */
export function signReport(e: GuardError): { title: string; text: string } {
  if (e instanceof MassChangeError) return guardReport(e);
  return {
    title: "The index was not signed",
    text: `\`\`\`text\n${e.message}\n\`\`\`\n\nThe previous index stays live. If somebody approved, revoked or changed something during this run, that may be why: the gateway started another run, which has it. Otherwise start sign-index by hand (Run workflow, not Re-run jobs, which is refused). If it stops with the same message again, find out why before anything else.`,
  };
}

/** A mod or release name as it may be shown to a maintainer. The gateway chose it, and guard 3 is there for one somebody took over. */
export const shown = (x: string) => {
  const at = x.indexOf("@"), ident = at < 0 ? x : x.slice(0, at);
  return /^[a-z0-9][a-z0-9_-]{0,63}\/[a-z0-9][a-z0-9_-]{0,63}$/.test(ident) && (at < 0 || REV_RE.test(x.slice(at + 1))) ? x : `<invalid name, ${x.length} characters>`;
};
const key = (ident: string, rev: string) => `${ident}@${rev}`;
export const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
/**
 * A signed revocation is lifted only when the gateway no longer reports it and reports instead an overturn that two different
 * admins agreed on (one asked, another approved) and that is newer than the revocation being lifted. The gateway merely
 * forgetting a revocation changes nothing, and an overturn older than the revocation (a stale decision left from an earlier
 * round) cannot lift a later revocation: that would need a fresh two-admin decision.
 */
export const liftable = (now: Revoked, o: Overturned | undefined, signed: Revoked) =>
  !now && !!o && !!o.askedBy && !!o.approvedBy && o.askedBy !== o.approvedBy && (!signed || Date.parse(o.at) > Date.parse(signed.at));

/** Every file of the new releases, hashed by a job that does nothing else (hash-releases.ts): `ident@rev` to its files. */
export type Hashes = Record<string, { archive: string; files: FileHash[] }>;
/** Whether the hash job read the same archive and got these files. */
export const hashedAlike = (h: Hashes, k: string, archive: string, files: FileHash[]) =>
  Object.hasOwn(h, k) && h[k]!.archive === archive && canonicalJson(h[k]!.files) === canonicalJson(files);

export function listSha256(files: FileHash[]): string {
  const sorted = files.map(({ path, sha256, size }) => ({ path, sha256, size })).sort(byPath);
  return createHash("sha256").update(canonicalJson(sorted)).digest("hex");
}

/**
 * How a new release lists its files: each one, or with many its code and one hash over all of them. The launcher finds in the
 * names whether an update brings code for the first time, and then asks the player (held_update in its core/updates.rs).
 */
export function listed(files: FileHash[]): { files: FileHash[]; allFiles?: FileList } {
  return files.length <= MANY_FILES ? { files } : { files: files.filter((f) => CODE_EXT.test(f.path)), allFiles: { count: files.length, sha256: listSha256(files) } };
}

/** The approved releases that no signed index holds yet. */
export function newReleases(previous: IndexPayload | null, state: State): { key: string; release: StateRelease }[] {
  const signed = new Set((previous?.mods ?? []).flatMap((m) => m.releases.map((r) => key(m.ident, r.rev))));
  return state.mods.flatMap((m) => m.releases.map((release) => ({ key: key(m.ident, release.rev), release }))).filter(({ key: k, release: r }) => !signed.has(k) && !r.revoked && !!r.review);
}

export async function buildIndex(opts: {
  previous: IndexPayload | null; startAfter?: number; state: State; now: Date; run: string; repo: string;
  fetch: (r: StateRelease, ident: string) => Promise<Fetched>; limits?: Limits; hashes?: Hashes;
}): Promise<{ payload: IndexPayload; added: string[]; revoked: string[]; lifted: string[]; refused: string[] }> {
  const limits = opts.limits ?? DEFAULT_LIMITS;
  const prev = new Map<string, Release>();
  const prevModRevoked = new Map<string, Revoked>();
  const prevAdult = new Map<string, boolean>();
  for (const m of opts.previous?.mods ?? []) {
    prevModRevoked.set(m.ident, m.revoked);
    prevAdult.set(m.ident, !!m.adult);
    for (const r of m.releases) prev.set(key(m.ident, r.rev), r);
  }
  const seen = new Set<string>();
  const added: string[] = [], revoked: string[] = [], lifted: string[] = [], refused: string[] = [], marks: string[] = [];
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
        releases.push({ ...old, revoked: lift ? null : old.revoked ?? revocationOf(s.revoked), withdrawn: !!s.withdrawn });
        continue;
      }
      if (s.revoked) continue; // revoked before it was ever signed: nothing to disable on any machine
      if (!s.review) { refused.push(`${shown(k)}: no approval recorded`); continue; }
      // Not downloaded at all then: it could not be signed, and revocations wait for every download.
      if (opts.hashes && !Object.hasOwn(opts.hashes, k)) { refused.push(`${shown(k)}: the hash job could not read it (that job's warnings say why)`); continue; }
      const got = await opts.fetch(s, m.ident);
      if (got.unread) { refused.push(`${shown(k)}: could not be read (${got.unread})`); continue; }
      if (got.archive.sha256 !== s.archive.sha256 || got.archive.size !== s.archive.size) { refused.push(`${shown(k)}: downloaded archive differs from the one reviewed`); continue; }
      if (!got.checksPassed) { refused.push(`${shown(k)}: checks failed again${got.why ? ` (${got.why})` : ""}`); continue; }
      if (opts.hashes && !hashedAlike(opts.hashes, k, s.archive.sha256, got.files)) { refused.push(`${shown(k)}: the hash job read other files or hashes from it than this one`); continue; }
      // A pack can declare a size its file does not have.
      if (!sameFiles(got.files, s.files)) { refused.push(`${shown(k)}: its files are not the ones the gateway listed for review`); continue; }
      const release: Release = {
        rev: s.rev, channel: s.channel, builds: s.builds, archive: archiveOf(s.archive), ...listed(got.files),
        review: { approvedBy: s.review.approvedBy, approvedAt: s.review.approvedAt, checkRun: isRunUrl(s.review.checkRun) ? s.review.checkRun : null }, revoked: null, authorSig: null, withdrawn: !!s.withdrawn,
      };
      const problem = releaseProblem(release);
      if (problem) { refused.push(`${shown(k)}: it has ${problem}`); continue; }
      releases.push(release);
      added.push(k);
    }
    const before = prevModRevoked.get(m.ident) ?? null;
    const liftMod = !!before && liftable(m.revoked, m.overturned, before);
    if (liftMod) lifted.push(m.ident);
    if (prevAdult.has(m.ident) && prevAdult.get(m.ident) !== (m.adult === true)) marks.push(m.ident);
    // A mod once signed stays listed, or the next index is refused as one that lost an entry.
    if (releases.length || m.revoked || prevModRevoked.has(m.ident)) mods.push({ ident: m.ident, revoked: liftMod ? null : before ?? revocationOf(m.revoked), ...(m.adult === true ? { adult: true as const } : {}), releases });
  }

  // Guard 2: entries never disappear (revoked ones included).
  const missing = [...prev.keys()].filter((k) => !seen.has(k));
  if (missing.length) throw new GuardError(`entries missing from the gateway's state: ${missing.slice(0, 5).map(shown).join(", ")}${missing.length > 5 ? ", ..." : ""}`);
  // Guard 3: no mass change without a manual run.
  if (!limits.allowMassChange && revoked.length > limits.maxNewRevocations) throw new MassChangeError("new revocations", revoked, limits.maxNewRevocations);
  if (!limits.allowMassChange && lifted.length > limits.maxLifted) throw new MassChangeError("revocations lifted", lifted, limits.maxLifted);
  if (!limits.allowMassChange && marks.length > limits.maxMarkChanges) throw new MassChangeError("18+ mark changes", marks, limits.maxMarkChanges);
  if (!limits.allowMassChange && added.length > limits.maxNewReleases) throw new MassChangeError("new releases", added, limits.maxNewReleases);

  mods.sort((a, b) => (a.ident < b.ident ? -1 : 1));
  const issued = opts.now;
  const payload: IndexPayload = {
    kind: "horizon.index", schema: 1, seq: (opts.previous?.seq ?? opts.startAfter ?? 0) + 1,
    // The time of the build: the sign job replaces both with the time of signing (issuedNow).
    issuedAt: iso(issued), expiresAt: iso(new Date(issued.getTime() + LIFETIME_DAYS * 86_400_000)),
    source: { repo: opts.repo, run: opts.run }, mods,
  };
  return { payload, added, revoked, lifted, refused };
}
