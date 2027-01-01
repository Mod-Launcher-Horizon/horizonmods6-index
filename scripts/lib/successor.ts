// The sign job's own check of what it is about to sign. The build job downloads untrusted packs, so the sign job does not take
// its word: against the previous signed index it checks the rules that keep launchers safe (seq goes up by one, signed
// entries never change, repeat or disappear, a sane validity window, no mass change), and against the gateway's state, which the
// sign job reads itself, that a new release is what was approved (its files too, whose hashes come from the hash job), that two admins agreed to every revocation it lifts, and that
// every revocation, 18+ mark and withdrawal is what the gateway reports: none made up and none left out. A revocation decided
// between the two jobs stops the run too; the gateway starts a new run for each decision, and that one has it.
import { IDENT_RE } from "@horizon/contracts";
import { canonicalJson, type IndexPayload, type Release, type Revoked } from "./canon.js";
import { DEFAULT_LIMITS, GuardError, LIFETIME_DAYS, MassChangeError, type Hashes, type Limits, type Overturned, type State, type StateRelease, hashedAlike, iso, liftable } from "./build.js";
import { REV_RE, archiveOf, payloadProblem, revocationOf, sameFiles } from "./shape.js";

const SKEW_MS = 10 * 60_000;
// What may change on a signed release: it can be revoked (or lifted by two admins), and withdrawn either way.
const fixed = (r: Release) => canonicalJson({ ...r, revoked: null, withdrawn: null });
// What the gateway approved. Not checkRun: a check run again between the two jobs would change it, and nobody acts on that link.
const approved = (r: Release | StateRelease) => canonicalJson({ channel: r.channel, builds: r.builds, archive: archiveOf(r.archive), by: r.review?.approvedBy ?? null, at: r.review?.approvedAt ?? null });
/** By name. Refuses a name listed twice: launchers read the first one, a Map keeps the last. */
function byName<T>(list: T[], name: (x: T) => string, prefix = ""): Map<string, T> {
  const map = new Map<string, T>();
  for (const x of list) {
    if (map.has(name(x))) throw new GuardError(`${prefix}${name(x)} is listed twice`);
    map.set(name(x), x);
  }
  return map;
}
/**
 * What this run does to a revocation. A signed one stays as it is until two admins overturned it, and is then lifted; without a
 * signed one, it is what the gateway reports.
 */
function revocation(k: string, signed: Revoked, next: Revoked, state: { revoked: Revoked; overturned?: Overturned }): "lifted" | "revoked" | null {
  const same = (a: Revoked, b: Revoked) => canonicalJson(revocationOf(a)) === canonicalJson(revocationOf(b));
  if (!signed) {
    if (!same(next, state.revoked)) throw new GuardError(`${k}: the revocation is not what the gateway reports`);
    return next ? "revoked" : null;
  }
  const lift = liftable(state.revoked, state.overturned, signed);
  if (next) {
    if (!same(next, signed)) throw new GuardError(`${k}: a signed revocation changed`);
    if (lift) throw new GuardError(`${k}: a revocation two admins overturned is not lifted`);
    return null;
  }
  if (!lift) throw new GuardError(`${k}: a revocation is lifted without an overturn by two admins`);
  return "lifted";
}

/** The gateway hands out the index the next one builds on. The published copy shows when it hands out an old one, which would drop what was revoked since. */
export function checkNotRolledBack(held: IndexPayload, published: IndexPayload): void {
  if (held.seq < published.seq) throw new GuardError(`the gateway holds an older index (seq ${held.seq}) than the published one (seq ${published.seq})`);
  if (held.seq === published.seq && canonicalJson(held) !== canonicalJson(published)) throw new GuardError(`there are two different indexes with seq ${held.seq}`);
}
const CATCH_UP_TRIES = 9, CATCH_UP_MS = 15_000;
/**
 * The index the gateway hands out, asked for again while it is older than the published one. An index stored a moment ago takes a
 * minute or more to be handed out everywhere, and two decisions in a row start two runs one right after the other.
 */
export async function caughtUp<T extends { index: IndexPayload }>(held: T, published: IndexPayload, again: () => Promise<T>, wait = (ms: number) => new Promise<unknown>((done) => setTimeout(done, ms))): Promise<T> {
  for (let n = 0; n < CATCH_UP_TRIES && held.index.seq < published.seq; n++) {
    await wait(CATCH_UP_MS);
    held = await again();
  }
  return held;
}
/**
 * Withdrawals and 18+ marks as they are now, not as the build job saw them. A creator can change them at any moment, and a run
 * refused for that would hold up everybody's revocations.
 */
export function withCurrentMarks(next: IndexPayload, state: State): IndexPayload {
  // The payload is not checked yet at this point.
  const problem = payloadProblem(next);
  if (problem) throw new GuardError(problem);
  return { ...next, mods: next.mods.map((m) => {
    const s = state.mods.find((x) => x.ident === m.ident);
    if (!s) return m;
    const { adult: _, ...rest } = m;
    return { ...rest, ...(s.adult === true ? { adult: true as const } : {}), releases: m.releases.map((r) => ({ ...r, withdrawn: !!s.releases.find((x) => x.rev === r.rev)?.withdrawn })) };
  }) };
}

/**
 * The payload with the moment of signing. The build job sets the time when it starts, and its downloads, a busy runner or a
 * person's approval of the signing can take longer than checkSuccessor allows: every revocation would wait for that.
 */
export const issuedNow = (next: IndexPayload, now = new Date()): IndexPayload => ({ ...next, issuedAt: iso(now), expiresAt: iso(new Date(now.getTime() + LIFETIME_DAYS * 86_400_000)) });

export function checkSuccessor(prev: IndexPayload | null, next: IndexPayload, o: { state: State; hashes: Hashes; repo?: string; limits?: Limits; freshStart?: boolean; startAfter?: number; now?: Date; run?: string }): void {
  const limits = o.limits ?? DEFAULT_LIMITS, now = (o.now ?? new Date()).getTime();
  if (next.kind !== "horizon.index" || next.schema !== 1) throw new GuardError("not an index payload");
  if (!prev && !o.freshStart) throw new GuardError("no previous signed index: a fresh start needs a maintainer's manual run");
  // Before anything else: from here on every name and value is what it looks like, also in an error.
  const problem = payloadProblem(next);
  if (problem) throw new GuardError(problem);
  const want = (prev?.seq ?? o.startAfter ?? 0) + 1;
  if (next.seq !== want) throw new GuardError(`seq ${Number(next.seq)} does not follow the previous index (${want - 1})`);
  const issued = Date.parse(next.issuedAt), expires = Date.parse(next.expiresAt);
  // The sign job has just set both times (issuedNow), so there these two hold; they are for a caller that did not.
  if (!(Math.abs(issued - now) <= SKEW_MS)) throw new GuardError("issuedAt is not now");
  if (!(expires > issued && expires - issued <= LIFETIME_DAYS * 86_400_000)) throw new GuardError("expiresAt is outside the index lifetime");
  if (o.run && next.source.run !== o.run) throw new GuardError("the payload was not built by this run");
  if (o.repo && next.source.repo !== o.repo) throw new GuardError("the payload names another repository");

  const mods = byName(next.mods, (m) => m.ident);
  const releases = new Map(next.mods.map((m) => [m.ident, byName(m.releases, (r) => r.rev, `${m.ident}@`)]));
  for (const m of prev?.mods ?? []) {
    if (!mods.has(m.ident)) throw new GuardError(`${m.ident} disappeared from the index`);
    for (const r of m.releases) if (!releases.get(m.ident)!.has(r.rev)) throw new GuardError(`${m.ident}@${r.rev} disappeared from the index`);
  }
  const signed = new Map((prev?.mods ?? []).map((m) => [m.ident, m]));
  // A name that is not one matches nothing in the payload, and must not get into an error either.
  const state = byName(o.state.mods.filter((m) => IDENT_RE.test(m.ident)), (m) => m.ident);
  // Nothing of it was ever signed, but a revocation of the whole mod is an entry all the same.
  for (const m of state.values()) if (m.revoked && !mods.has(m.ident)) throw new GuardError(`${m.ident}: a revocation the gateway reports is left out`);

  const revoked: string[] = [], lifted: string[] = [], marks: string[] = [], added: string[] = [];
  const count = (k: string, c: ReturnType<typeof revocation>) => { if (c === "lifted") lifted.push(k); else if (c) revoked.push(k); };
  for (const m of next.mods) {
    const old = signed.get(m.ident), s = state.get(m.ident);
    if (!s) throw new GuardError(`${m.ident}: the gateway does not report this mod`);
    count(m.ident, revocation(m.ident, old?.revoked ?? null, m.revoked, s));
    if ((m.adult ?? false) !== (s.adult === true)) throw new GuardError(`${m.ident}: the 18+ mark is not what the gateway reports`);
    if (old && !!old.adult !== !!m.adult) marks.push(m.ident);
    const reported = byName(s.releases.filter((r) => REV_RE.test(r.rev)), (r) => r.rev, `${m.ident}@`);
    for (const r of m.releases) {
      const k = `${m.ident}@${r.rev}`;
      const was = old?.releases.find((x) => x.rev === r.rev), now = reported.get(r.rev);
      if (was) {
        if (fixed(r) !== fixed(was)) throw new GuardError(`${k}: signed data changed`);
        if (!now) throw new GuardError(`${k}: the gateway does not report this release`);
      } else {
        if (r.revoked) throw new GuardError(`${k}: a new entry cannot arrive revoked`);
        if (!now?.review || approved(now) !== approved(r)) throw new GuardError(`${k}: not what the gateway approved`);
        if (!sameFiles(r.files, now.files)) throw new GuardError(`${k}: its files are not the ones the gateway reports`);
        if (!hashedAlike(o.hashes, k, r.archive.sha256, r.files)) throw new GuardError(`${k}: its file hashes are not the ones the hash job got`);
        added.push(k);
      }
      count(k, revocation(k, was?.revoked ?? null, r.revoked, now));
      if ((r.withdrawn ?? false) !== !!now.withdrawn) throw new GuardError(`${k}: withdrawn is not what the gateway reports`);
    }
  }
  if (limits.allowMassChange) return;
  if (revoked.length > limits.maxNewRevocations) throw new MassChangeError("new revocations", revoked, limits.maxNewRevocations);
  if (lifted.length > limits.maxLifted) throw new MassChangeError("revocations lifted", lifted, limits.maxLifted);
  if (marks.length > limits.maxMarkChanges) throw new MassChangeError("18+ mark changes", marks, limits.maxMarkChanges);
  if (added.length > limits.maxNewReleases) throw new MassChangeError("new releases", added, limits.maxNewReleases);
}
