import { describe, expect, it } from "vitest";
import type { IndexPayload, Release } from "../scripts/lib/canon.js";
import { type State, type StateRelease, buildIndex } from "../scripts/lib/build.js";
import { checkNotRolledBack, checkSuccessor, withCurrentMarks } from "../scripts/lib/successor.js";

const now = new Date("2026-12-22T12:00:00Z");
const rel = (rev: string, over: Partial<Release> = {}): Release => ({
  rev, channel: "stable", builds: ["any"], archive: { sha256: "a".repeat(64), size: 10, at: `github:o/r@${"c".repeat(40)}:${rev}.hzpack` },
  files: [{ path: "pack.json", sha256: "b".repeat(64), size: 2 }], review: { approvedBy: "mod", approvedAt: "2026-12-01T00:00:00Z", checkRun: null },
  revoked: null, authorSig: null, withdrawn: false, ...over,
});
const index = (seq: number, mods: IndexPayload["mods"], o: Partial<IndexPayload> = {}): IndexPayload => ({
  kind: "horizon.index", schema: 1, seq, issuedAt: "2026-12-22T12:00:00Z", expiresAt: "2027-01-05T12:00:00Z", source: { repo: "x", run: "7" }, mods, ...o,
});
const prev = index(4, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0")] }]);
/** The gateway's state for these mods: what it approved, with nothing revoked or overturned. */
const stateOf = (mods: IndexPayload["mods"], over: Partial<StateRelease> = {}): State => ({ mods: mods.map((m) => ({ ident: m.ident, revoked: null, releases: m.releases.map((r) => ({ ...r, revoked: null, ...over })) })) });
const ok = (next: IndexPayload, o = {}) => checkSuccessor(prev, next, { now, run: "7", state: stateOf(next.mods), ...o });

describe("the sign job's own check against the previous index", () => {
  it("passes a next index that only adds, revokes or withdraws", () => {
    for (const releases of [[rel("1.0.0", { withdrawn: true }), rel("1.1.0")], [rel("1.0.0", { revoked: { at: "2026-12-22T11:00:00Z", reason: "malware" } })]]) {
      const next = index(5, [{ ident: "o/a", revoked: null, releases }]);
      expect(() => ok(next, { state: { mods: next.mods } })).not.toThrow();
    }
  });

  it("takes revocations and withdrawals only as the gateway reports them, and leaves none out", () => {
    const why = { at: "2026-12-22T11:00:00Z", reason: "malware" };
    const list = (mod: typeof why | null, release: typeof why | null, withdrawn = false) => [{ ident: "o/a", revoked: mod, releases: [rel("1.0.0", { revoked: release, withdrawn })] }];
    const run = (next: IndexPayload["mods"], reported: IndexPayload["mods"]) => () => checkSuccessor(prev, index(5, next), { now, run: "7", state: { mods: reported } as State });
    for (const same of [list(null, null), list(why, null), list(null, why), list(null, null, true)]) expect(run(same, same)).not.toThrow();
    for (const [next, reported] of [[list(why, null), list(null, null)], [list(null, null), list(why, null)], [list({ ...why, reason: "x" }, null), list(why, null)]] as const) expect(run(next, reported)).toThrow(/o\/a: the revocation is not what the gateway reports/);
    for (const [next, reported] of [[list(null, why), list(null, null)], [list(null, null), list(null, why)]] as const) expect(run(next, reported)).toThrow(/o\/a@1.0.0: the revocation is not what the gateway reports/);
    for (const on of [true, false]) expect(run(list(null, null, on), list(null, null, !on))).toThrow(/o\/a@1.0.0: withdrawn is not what the gateway reports/);
    // a mod never signed before: revoked by the gateway but left out, or listed though the gateway does not know it
    const other = { ident: "o/b", revoked: why, releases: [] };
    expect(run([...list(null, null), other], [...list(null, null), other])).not.toThrow();
    expect(run(list(null, null), [...list(null, null), other])).toThrow(/o\/b: revoked, but left out/);
    expect(run([...list(null, null), other], list(null, null))).toThrow(/o\/b: not in the gateway's state/);
    // a new release that is revoked by the time it would be signed
    const fresh = [{ ident: "o/a", revoked: null, releases: [rel("1.0.0"), rel("1.1.0")] }], late = structuredClone(fresh);
    late[0]!.releases[1]!.revoked = why;
    expect(run(fresh, late)).toThrow(/o\/a@1.1.0: the revocation is not what the gateway reports/);
  });

  it("signs the withdrawals and 18+ marks of the moment, so a creator who hides a mod during a run cannot hold up a revocation", () => {
    const why = { at: "2026-12-22T11:00:00Z", reason: "malware" };
    const before = index(4, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0")] }, { ident: "o/b", revoked: null, adult: true, releases: [rel("1.0.0")] }]);
    const built = index(5, [{ ident: "o/a", revoked: why, releases: [rel("1.0.0")] }, { ident: "o/b", revoked: null, adult: true, releases: [rel("1.0.0")] }]);
    const state: State = { mods: [{ ident: "o/a", revoked: why, releases: [rel("1.0.0")] }, { ident: "o/b", revoked: null, adult: false, releases: [rel("1.0.0", { withdrawn: true })] }] };
    const next = withCurrentMarks(built, state);
    expect(next.mods[1]).toEqual({ ident: "o/b", revoked: null, releases: [rel("1.0.0", { withdrawn: true })] });
    expect(next.mods[0]).toEqual(built.mods[0]);
    expect(() => checkSuccessor(before, next, { now, run: "7", state })).not.toThrow();
  });

  it("starts afresh after the published number, which launchers have already seen", () => {
    const run = (seq: number) => () => checkSuccessor(null, index(seq, []), { now, state: { mods: [] }, freshStart: true, startAfter: 9 });
    expect(run(10)).not.toThrow();
    expect(run(1)).toThrow(/does not follow/);
  });

  it("refuses to build on an older index than the published one, or on another one of the same number", () => {
    expect(() => checkNotRolledBack(prev, index(3, []))).not.toThrow();
    expect(() => checkNotRolledBack(prev, structuredClone(prev))).not.toThrow();
    expect(() => checkNotRolledBack(prev, index(5, []))).toThrow(/older index \(seq 4\) than the published one \(seq 5\)/);
    expect(() => checkNotRolledBack(prev, index(4, []))).toThrow(/two different indexes with seq 4/);
  });

  it("refuses a seq that does not follow by one, and no previous index without a fresh start", () => {
    expect(() => ok(index(9, prev.mods))).toThrow(/does not follow/);
    expect(() => ok(index(4, prev.mods))).toThrow(/does not follow/);
    expect(() => checkSuccessor(null, index(1, []), { now, state: { mods: [] } })).toThrow(/fresh start/);
    expect(() => checkSuccessor(null, index(1, []), { now, state: { mods: [] }, freshStart: true })).not.toThrow();
  });

  it("refuses changed or missing signed entries", () => {
    expect(() => ok(index(5, []))).toThrow(/o\/a disappeared/);
    expect(() => ok(index(5, [{ ident: "o/a", revoked: null, releases: [] }]))).toThrow(/o\/a@1.0.0 disappeared/);
    expect(() => ok(index(5, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0", { archive: { sha256: "f".repeat(64), size: 10, at: "x" } })] }]))).toThrow(/signed data changed/);
    expect(() => ok(index(5, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0"), rel("2.0.0", { revoked: { at: "x", reason: "y" } })] }]))).toThrow(/arrive revoked/);
  });

  it("refuses a validity window that is not now, or longer than an index lives, and a payload from another run", () => {
    expect(() => ok(index(5, prev.mods, { issuedAt: "2026-12-20T12:00:00Z" }))).toThrow(/issuedAt/);
    expect(() => ok(index(5, prev.mods, { expiresAt: "2027-06-01T00:00:00Z" }))).toThrow(/expiresAt/);
    expect(() => ok(index(5, prev.mods, { source: { repo: "x", run: "6" } }))).toThrow(/this run/);
  });

  it("refuses a mod or a release listed twice: a launcher reads the first one", () => {
    const changed = rel("1.0.0", { archive: { sha256: "f".repeat(64), size: 10, at: "x" } });
    expect(() => ok(index(5, [{ ident: "o/a", revoked: null, releases: [changed] }, ...prev.mods]))).toThrow(/o\/a is listed twice/);
    expect(() => ok(index(5, [{ ident: "o/a", revoked: null, releases: [changed, rel("1.0.0")] }]))).toThrow(/o\/a@1.0.0 is listed twice/);
  });

  it("lifts or changes a signed revocation only when the gateway reports a newer overturn by two admins", () => {
    const revoked = { at: "2026-12-20T00:00:00Z", reason: "malware" };
    const before = index(4, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0", { revoked })] }, { ident: "o/b", revoked, releases: [rel("1.0.0")] }]);
    const lift = (which: number, now2: typeof revoked | null, overturned: StateRelease["overturned"], still: typeof revoked | null = null) => {
      const next = index(5, structuredClone(before.mods));
      if (which) next.mods[1]!.revoked = now2; else next.mods[0]!.releases[0]!.revoked = now2;
      const state = stateOf(next.mods);
      if (which) Object.assign(state.mods[1]!, { overturned, revoked: still }); else Object.assign(state.mods[0]!.releases[0]!, { overturned, revoked: still });
      return () => checkSuccessor(before, next, { now, run: "7", state });
    };
    const good = { at: "2026-12-21T00:00:00Z", askedBy: "chief", approvedBy: "boss" };
    for (const which of [0, 1]) {
      expect(lift(which, null, good)).not.toThrow();
      for (const bad of [undefined, { ...good, approvedBy: "chief" }, { ...good, at: "2026-12-19T00:00:00Z" }]) expect(lift(which, null, bad)).toThrow(/without an overturn/);
      expect(lift(which, null, good, revoked)).toThrow(/without an overturn/);
      expect(lift(which, { ...revoked, at: "2020-01-01T00:00:00Z" }, good)).toThrow(/revocation changed/);
    }
  });

  it("adds only what the gateway approved", () => {
    const next = index(5, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0"), rel("1.1.0")] }]);
    expect(() => ok(next, { state: stateOf(prev.mods) })).toThrow(/o\/a@1.1.0: not what the gateway approved/);
    expect(() => ok(next, { state: stateOf(next.mods, { review: null }) })).toThrow(/not what the gateway approved/);
    expect(() => ok(next, { state: stateOf(next.mods, { archive: { sha256: "e".repeat(64), size: 10, at: "x" } }) })).toThrow(/not what the gateway approved/);
  });

  it("takes an 18+ mark, on or off, only when the gateway reports it, and not many at once", () => {
    const many = (adult: boolean) => Array.from({ length: 6 }, (_, i) => ({ ident: `o/m${i}`, revoked: null, ...(adult ? { adult: true as const } : {}), releases: [rel("1.0.0")] }));
    const state = (adult: boolean): State => ({ mods: stateOf(many(false)).mods.map((m) => ({ ...m, adult })) });
    for (const on of [true, false]) {
      const next = many(!on).map((m, i) => (i ? m : many(on)[0]!));
      expect(() => checkSuccessor(index(4, many(!on)), index(5, next), { now, state: state(on) })).not.toThrow();
      expect(() => checkSuccessor(index(4, many(!on)), index(5, next), { now, state: state(!on) })).toThrow(/o\/m0: the 18\+ mark is not what the gateway reports/);
      expect(() => checkSuccessor(index(4, many(!on)), index(5, many(on)), { now, state: state(on) })).toThrow(/6 18\+ mark changes/);
      expect(() => checkSuccessor(index(4, []), index(5, many(on)), { now, state: state(!on) })).toThrow(/18\+ mark/);
    }
  });

  it("keeps the mass-change limits unless a maintainer lifted them", () => {
    const many = index(5, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0"), ...Array.from({ length: 21 }, (_, i) => rel(`2.0.${i}`))] }]);
    expect(() => ok(many)).toThrow(/21 new releases/);
    expect(() => ok(many, { limits: { maxNewRevocations: 5, maxNewReleases: 20, maxLifted: 5, allowMassChange: true } })).not.toThrow();
  });

  it("accepts what the build job makes of the gateway's state: an added release, and lifted revocations", async () => {
    const revoked = { at: "2026-12-20T00:00:00Z", reason: "malware" }, overturned = { at: "2026-12-21T00:00:00Z", askedBy: "chief", approvedBy: "boss" };
    const before = index(4, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0", { revoked })] }, { ident: "o/empty", revoked, releases: [] }]);
    const state = stateOf([{ ident: "o/a", revoked: null, releases: [rel("1.0.0"), rel("1.1.0")] }, { ident: "o/empty", revoked: null, releases: [] }]);
    state.mods[0]!.releases[0]!.overturned = overturned;
    state.mods[1]!.overturned = overturned;
    const { payload, lifted, added } = await buildIndex({ previous: before, state, now, run: "7", repo: "x", fetch: async (r) => ({ archive: r.archive, files: rel(r.rev).files, checksPassed: true }) });
    expect([lifted, added]).toEqual([["o/a@1.0.0", "o/empty"], ["o/a@1.1.0"]]);
    expect(() => checkSuccessor(before, payload, { now, run: "7", state })).not.toThrow();
  });
});
