// The sign job's own check of what it is about to sign. The build job downloads untrusted packs, so the sign job does not take
// its word: against the previous signed index it checks the rules that keep launchers safe (seq goes up by one, signed
// entries never change, repeat or disappear, a sane validity window, no mass change), and against the gateway's state, which the
// sign job reads itself, that a new release is what was approved, that every revocation and withdrawal is there as the gateway
// reports it, and that two admins agreed to every revocation it lifts. A decision made between the two jobs stops the run too.
import { canonicalJson, type IndexPayload, type Release, type Revoked } from "./canon.js";
import { DEFAULT_LIMITS, GuardError, LIFETIME_DAYS, type Limits, type Overturned, type State, type StateRelease, liftable } from "./build.js";

const SKEW_MS = 10 * 60_000;
// What may change on a signed release: it can be revoked (or lifted by two admins), and withdrawn either way.
const fixed = (r: Release) => canonicalJson({ ...r, revoked: null, withdrawn: null });
// What the gateway approved. Not checkRun: a check run again between the two jobs would change it.
const approved = (r: Release | StateRelease) => canonicalJson({ channel: r.channel, builds: r.builds, archive: r.archive, by: r.review?.approvedBy ?? null, at: r.review?.approvedAt ?? null });
/** By name. Refuses a name listed twice: launchers read the first one, a Map keeps the last. */
function byName<T>(list: T[], name: (x: T) => string, prefix = ""): Map<string, T> {
  const map = new Map<string, T>();
  for (const x of list) {
    if (map.has(name(x))) throw new GuardError(`${prefix}${name(x)} is listed twice`);
    map.set(name(x), x);
  }
  return map;
}
/** True when this revocation is lifted, which takes an overturn; a signed one never changes otherwise. */
function isLifted(k: string, signed: Revoked, next: Revoked, state: { revoked: Revoked; overturned?: Overturned } | undefined): boolean {
  if (!signed) return false;
  if (next) {
    if (canonicalJson(next) !== canonicalJson(signed)) throw new GuardError(`${k}: a signed revocation changed`);
    return false;
  }
  if (!state || !liftable(state.revoked, state.overturned, signed)) throw new GuardError(`${k}: a revocation is lifted without an overturn by two admins`);
  return true;
}

/** The gateway hands out the index the next one builds on. The published copy shows when it hands out an old one, which would drop what was revoked since. */
export function checkNotRolledBack(held: IndexPayload, published: IndexPayload): void {
  if (held.seq < published.seq) throw new GuardError(`the gateway holds an older index (seq ${held.seq}) than the published one (seq ${published.seq})`);
  if (held.seq === published.seq && canonicalJson(held) !== canonicalJson(published)) throw new GuardError(`there are two different indexes with seq ${held.seq}`);
}
/**
 * Withdrawals and 18+ marks as they are now, not as the build job saw them. A creator can change them at any moment, and a run
 * refused for that would hold up everybody's revocations.
 */
export function withCurrentMarks(next: IndexPayload, state: State): IndexPayload {
  return { ...next, mods: next.mods.map((m) => {
    const s = state.mods.find((x) => x.ident === m.ident);
    if (!s) return m;
    const { adult: _, ...rest } = m;
    return { ...rest, ...(s.adult ? { adult: true as const } : {}), releases: m.releases.map((r) => ({ ...r, withdrawn: !!s.releases.find((x) => x.rev === r.rev)?.withdrawn })) };
  }) };
}
/** A signed revocation stands or was lifted (isLifted); any other is exactly the gateway's. */
function checkRevoked(k: string, signed: Revoked, next: Revoked, state: { revoked: Revoked }): void {
  if (!signed && canonicalJson(next) !== canonicalJson(state.revoked)) throw new GuardError(`${k}: the revocation is not what the gateway reports`);
}

export function checkSuccessor(prev: IndexPayload | null, next: IndexPayload, o: { state: State; limits?: Limits; freshStart?: boolean; startAfter?: number; now?: Date; run?: string }): void {
  const limits = o.limits ?? DEFAULT_LIMITS, now = (o.now ?? new Date()).getTime();
  if (next.kind !== "horizon.index" || next.schema !== 1) throw new GuardError("not an index payload");
  if (!prev && !o.freshStart) throw new GuardError("no previous signed index: a fresh start needs a maintainer's manual run");
  const want = (prev?.seq ?? o.startAfter ?? 0) + 1;
  if (next.seq !== want) throw new GuardError(`seq ${next.seq} does not follow the previous index (${want - 1})`);
  const issued = Date.parse(next.issuedAt), expires = Date.parse(next.expiresAt);
  if (!(Math.abs(issued - now) <= SKEW_MS)) throw new GuardError("issuedAt is not now");
  if (!(expires > issued && expires - issued <= LIFETIME_DAYS * 86_400_000)) throw new GuardError("expiresAt is outside the index lifetime");
  if (o.run && next.source?.run !== o.run) throw new GuardError("the payload was not built by this run");

  const mods = byName(next.mods, (m) => m.ident);
  const releases = new Map(next.mods.map((m) => [m.ident, byName(m.releases, (r) => r.rev, `${m.ident}@`)]));
  const stateMod = (ident: string) => o.state.mods.find((m) => m.ident === ident);
  const stateRelease = (ident: string, rev: string) => stateMod(ident)?.releases.find((r) => r.rev === rev);
  const seen = new Set<string>();
  let revoked = 0, lifted = 0, marks = 0;
  for (const m of prev?.mods ?? []) {
    const now = mods.get(m.ident);
    if (!now) throw new GuardError(`${m.ident} disappeared from the index`);
    if (!!m.adult !== !!now.adult) {
      if (!!now.adult !== !!stateMod(m.ident)?.adult) throw new GuardError(`${m.ident}: the 18+ mark is not what the gateway reports`);
      marks++;
    }
    if (isLifted(m.ident, m.revoked, now.revoked, stateMod(m.ident))) lifted++;
    if (!m.revoked && now.revoked) revoked++;
    const rels = releases.get(m.ident)!;
    for (const r of m.releases) {
      const k = `${m.ident}@${r.rev}`;
      const n = rels.get(r.rev);
      if (!n) throw new GuardError(`${k} disappeared from the index`);
      if (fixed(n) !== fixed(r)) throw new GuardError(`${k}: signed data changed`);
      if (isLifted(k, r.revoked, n.revoked, stateRelease(m.ident, r.rev))) lifted++;
      if (!r.revoked && n.revoked) revoked++;
      seen.add(k);
    }
  }
  let added = 0;
  for (const s of o.state.mods) if (s.revoked && !mods.has(s.ident)) throw new GuardError(`${s.ident}: revoked, but left out of the index`);
  for (const m of next.mods) {
    const reported = stateMod(m.ident), signed = prev?.mods.find((p) => p.ident === m.ident);
    if (!reported) throw new GuardError(`${m.ident}: not in the gateway's state`);
    checkRevoked(m.ident, signed?.revoked ?? null, m.revoked, reported);
    for (const r of m.releases) {
      const s = stateRelease(m.ident, r.rev);
      if (!s) throw new GuardError(`${m.ident}@${r.rev}: not what the gateway approved`);
      if (!seen.has(`${m.ident}@${r.rev}`) && r.revoked) throw new GuardError(`${m.ident}@${r.rev}: a new entry cannot arrive revoked`);
      checkRevoked(`${m.ident}@${r.rev}`, signed?.releases.find((p) => p.rev === r.rev)?.revoked ?? null, r.revoked, s);
      if (!!r.withdrawn !== !!s.withdrawn) throw new GuardError(`${m.ident}@${r.rev}: withdrawn is not what the gateway reports`);
    }
    if (!prev?.mods.some((p) => p.ident === m.ident)) {
      if (m.revoked) revoked++;
      if (!!m.adult !== !!stateMod(m.ident)?.adult) throw new GuardError(`${m.ident}: the 18+ mark is not what the gateway reports`);
    }
    for (const r of m.releases) if (!seen.has(`${m.ident}@${r.rev}`)) {
      const s = stateRelease(m.ident, r.rev);
      if (!s?.review || approved(s) !== approved(r)) throw new GuardError(`${m.ident}@${r.rev}: not what the gateway approved`);
      added++;
    }
  }
  if (limits.allowMassChange) return;
  if (revoked > limits.maxNewRevocations) throw new GuardError(`${revoked} new revocations in one run (limit ${limits.maxNewRevocations})`);
  if (lifted > (limits.maxLifted ?? DEFAULT_LIMITS.maxLifted!)) throw new GuardError(`${lifted} revocations lifted in one run`);
  const maxMarks = limits.maxMarkChanges ?? DEFAULT_LIMITS.maxMarkChanges!;
  if (marks > maxMarks) throw new GuardError(`${marks} 18+ mark changes in one run (limit ${maxMarks})`);
  if (added > limits.maxNewReleases) throw new GuardError(`${added} new releases in one run (limit ${limits.maxNewReleases})`);
}
