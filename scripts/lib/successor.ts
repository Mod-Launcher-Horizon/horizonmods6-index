// The sign job's own check of what it is about to sign. The build job downloads untrusted packs, so the sign job does not take
// its word: against the previous signed index it checks the rules that keep launchers safe (seq goes up by one, signed
// entries never change or disappear, a sane validity window, no mass change), with nothing but the two indexes.
import { canonicalJson, type IndexPayload, type Release } from "./canon.js";
import { DEFAULT_LIMITS, GuardError, LIFETIME_DAYS, type Limits } from "./build.js";

const SKEW_MS = 10 * 60_000;
// What may change on a signed release: it can be revoked (or lifted by two admins), and withdrawn either way.
const fixed = (r: Release) => canonicalJson({ ...r, revoked: null, withdrawn: null });

export function checkSuccessor(prev: IndexPayload | null, next: IndexPayload, o: { limits?: Limits; freshStart?: boolean; now?: Date; run?: string } = {}): void {
  const limits = o.limits ?? DEFAULT_LIMITS, now = (o.now ?? new Date()).getTime();
  if (next.kind !== "horizon.index" || next.schema !== 1) throw new GuardError("not an index payload");
  if (!prev && !o.freshStart) throw new GuardError("no previous signed index: a fresh start needs a maintainer's manual run");
  const want = (prev?.seq ?? 0) + 1;
  if (next.seq !== want) throw new GuardError(`seq ${next.seq} does not follow the previous index (${want - 1})`);
  const issued = Date.parse(next.issuedAt), expires = Date.parse(next.expiresAt);
  if (!(Math.abs(issued - now) <= SKEW_MS)) throw new GuardError("issuedAt is not now");
  if (!(expires > issued && expires - issued <= LIFETIME_DAYS * 86_400_000)) throw new GuardError("expiresAt is outside the index lifetime");
  if (o.run && next.source?.run !== o.run) throw new GuardError("the payload was not built by this run");

  const mods = new Map(next.mods.map((m) => [m.ident, m]));
  const seen = new Set<string>();
  let revoked = 0, lifted = 0;
  for (const m of prev?.mods ?? []) {
    const now = mods.get(m.ident);
    if (!now) throw new GuardError(`${m.ident} disappeared from the index`);
    if (m.revoked && !now.revoked) lifted++;
    if (!m.revoked && now.revoked) revoked++;
    const rels = new Map(now.releases.map((r) => [r.rev, r]));
    for (const r of m.releases) {
      const k = `${m.ident}@${r.rev}`;
      const n = rels.get(r.rev);
      if (!n) throw new GuardError(`${k} disappeared from the index`);
      if (fixed(n) !== fixed(r)) throw new GuardError(`${k}: signed data changed`);
      if (r.revoked && !n.revoked) lifted++;
      if (!r.revoked && n.revoked) revoked++;
      seen.add(k);
    }
  }
  let added = 0;
  for (const m of next.mods) {
    if (!prev?.mods.some((p) => p.ident === m.ident) && m.revoked) revoked++;
    for (const r of m.releases) if (!seen.has(`${m.ident}@${r.rev}`)) {
      if (r.revoked) throw new GuardError(`${m.ident}@${r.rev}: a new entry cannot arrive revoked`);
      added++;
    }
  }
  if (limits.allowMassChange) return;
  if (revoked > limits.maxNewRevocations) throw new GuardError(`${revoked} new revocations in one run (limit ${limits.maxNewRevocations})`);
  if (lifted > (limits.maxLifted ?? DEFAULT_LIMITS.maxLifted!)) throw new GuardError(`${lifted} revocations lifted in one run`);
  if (added > limits.maxNewReleases) throw new GuardError(`${added} new releases in one run (limit ${limits.maxNewReleases})`);
}
