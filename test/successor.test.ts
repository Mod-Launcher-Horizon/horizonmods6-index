import { describe, expect, it } from "vitest";
import type { IndexPayload, Release } from "../scripts/lib/canon.js";
import { type Hashes, MANY_FILES, type State, type StateRelease, buildIndex, listed } from "../scripts/lib/build.js";
import { checkNotRolledBack, checkSuccessor as realCheck, issuedNow, withCurrentMarks } from "../scripts/lib/successor.js";

const now = new Date("2026-12-22T12:00:00Z");
const rel = (rev: string, over: Partial<Release> = {}): Release => ({
  rev, channel: "stable", builds: ["any"], archive: { sha256: "a".repeat(64), size: 10, at: `github:o/r@${"c".repeat(40)}:${rev}.hzpack` },
  files: [{ path: "pack.json", sha256: "b".repeat(64), size: 2 }], review: { approvedBy: "mod", approvedAt: "2026-12-01T00:00:00Z", checkRun: null },
  revoked: null, authorSig: null, withdrawn: false, ...over,
});
const index = (seq: number, mods: IndexPayload["mods"], o: Partial<IndexPayload> = {}): IndexPayload => ({
  kind: "horizon.index", schema: 1, seq, issuedAt: "2026-12-22T12:00:00Z", expiresAt: "2027-01-05T12:00:00Z", source: { repo: "x", run: "7" }, mods, ...o,
});
const prev = index(4, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0")] }]);
/** The gateway's state for these mods: it approved them, and reports the same revocations and withdrawals; nothing is overturned. */
const stateOf = (mods: IndexPayload["mods"], over: Partial<StateRelease> = {}): State => ({ mods: mods.map((m) => ({ ident: m.ident, revoked: m.revoked, releases: m.releases.map((r) => ({ ...r, ...over })) })) });
/** What an honest hash job writes: here, what the payload says. */
const hashesOf = (mods: IndexPayload["mods"]): Hashes => Object.fromEntries(mods.flatMap((m) => m.releases.map((r) => [`${m.ident}@${r.rev}`, { archive: r.archive.sha256, files: r.files }])));
const checkSuccessor = (before: IndexPayload | null, next: IndexPayload, o: Omit<Parameters<typeof realCheck>[2], "hashes"> & { hashes?: Hashes }) => {
  let hashes = {};
  try { hashes = hashesOf(next.mods); } catch { /* a payload that is not one */ }
  realCheck(before, next, { hashes, ...o });
};
const ok = (next: IndexPayload, o = {}) => checkSuccessor(prev, next, { now, run: "7", state: stateOf(next.mods), ...o });

describe("the sign job's own check against the previous index", () => {
  it("passes a next index that only adds, revokes or withdraws", () => {
    for (const releases of [[rel("1.0.0", { withdrawn: true }), rel("1.1.0")], [rel("1.0.0", { revoked: { at: "2026-12-22T11:00:00Z", reason: "malware" } })]]) {
      const next = index(5, [{ ident: "oo/aa", revoked: null, releases }]);
      expect(() => ok(next, { state: { mods: next.mods } })).not.toThrow();
    }
  });

  it("takes revocations and withdrawals only as the gateway reports them, and leaves none out", () => {
    const why = { at: "2026-12-22T11:00:00Z", reason: "malware" };
    const list = (mod: typeof why | null, release: typeof why | null, withdrawn = false) => [{ ident: "oo/aa", revoked: mod, releases: [rel("1.0.0", { revoked: release, withdrawn })] }];
    const run = (next: IndexPayload["mods"], reported: IndexPayload["mods"]) => () => checkSuccessor(prev, index(5, next), { now, run: "7", state: { mods: reported } as State });
    for (const same of [list(null, null), list(why, null), list(null, why), list(null, null, true)]) expect(run(same, same)).not.toThrow();
    for (const [next, reported] of [[list(why, null), list(null, null)], [list(null, null), list(why, null)], [list({ ...why, reason: "x" }, null), list(why, null)]] as const) expect(run(next, reported)).toThrow(/oo\/aa: the revocation is not what the gateway reports/);
    for (const [next, reported] of [[list(null, why), list(null, null)], [list(null, null), list(null, why)]] as const) expect(run(next, reported)).toThrow(/oo\/aa@1.0.0: the revocation is not what the gateway reports/);
    for (const on of [true, false]) expect(run(list(null, null, on), list(null, null, !on))).toThrow(/oo\/aa@1.0.0: withdrawn is not what the gateway reports/);
    // a mod never signed before: revoked by the gateway but left out, or listed though the gateway does not know it
    const other = { ident: "oo/bb", revoked: why, releases: [] };
    expect(run([...list(null, null), other], [...list(null, null), other])).not.toThrow();
    expect(run(list(null, null), [...list(null, null), other])).toThrow(/oo\/bb: a revocation the gateway reports is left out/);
    expect(run([...list(null, null), other], list(null, null))).toThrow(/oo\/bb: the gateway does not report this mod/);
    // a new release that is revoked by the time it would be signed
    const fresh = [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), rel("1.1.0")] }], late = structuredClone(fresh);
    late[0]!.releases[1]!.revoked = why;
    expect(run(fresh, late)).toThrow(/oo\/aa@1.1.0: the revocation is not what the gateway reports/);
  });

  it("signs the withdrawals and 18+ marks of the moment, so a creator who hides a mod during a run cannot hold up a revocation", () => {
    const why = { at: "2026-12-22T11:00:00Z", reason: "malware" };
    const before = index(4, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0")] }, { ident: "oo/bb", revoked: null, adult: true, releases: [rel("1.0.0")] }]);
    const built = index(5, [{ ident: "oo/aa", revoked: why, releases: [rel("1.0.0")] }, { ident: "oo/bb", revoked: null, adult: true, releases: [rel("1.0.0")] }]);
    const state: State = { mods: [{ ident: "oo/aa", revoked: why, releases: [rel("1.0.0")] }, { ident: "oo/bb", revoked: null, adult: false, releases: [rel("1.0.0", { withdrawn: true })] }] };
    const next = withCurrentMarks(built, state);
    expect(next.mods[1]).toEqual({ ident: "oo/bb", revoked: null, releases: [rel("1.0.0", { withdrawn: true })] });
    expect(next.mods[0]).toEqual(built.mods[0]);
    expect(() => checkSuccessor(before, next, { now, run: "7", state })).not.toThrow();
  });

  it("signs a release listed by one hash only when that hash and its code are what the hash job and the gateway have", () => {
    const all = Array.from({ length: MANY_FILES + 1 }, (_, i) => ({ path: i ? `t/${String(i).padStart(4, "0")}.dds` : "native/x.so", sha256: "b".repeat(64), size: i }));
    const run = (over: Partial<Release>, reported = all, hashed = all) => () => {
      const next = index(5, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", { ...listed(all), ...over })] }]);
      const state = stateOf(next.mods);
      state.mods[0]!.releases[1]!.files = reported;
      checkSuccessor(prev, next, { now, run: "7", state, hashes: { "oo/aa@1.1.0": { archive: "a".repeat(64), files: hashed } } });
    };
    expect(run({})).not.toThrow();
    const { allFiles } = listed(all);
    const swapped = all.map((f, i) => (i === 5 ? { ...f, sha256: "c".repeat(64) } : f));
    // the code left out, another hash, and a full list in place of the short one
    for (const over of [{ files: [] }, { allFiles: { ...allFiles!, sha256: "c".repeat(64) } }, { allFiles: { ...allFiles!, count: 102 } }, { files: all, allFiles: undefined }]) expect(run(over)).toThrow(/file hashes are not the ones the hash job got/);
    expect(run({}, all, swapped)).toThrow(/file hashes are not the ones the hash job got/);
    expect(run({}, all.slice(1))).toThrow(/files are not the ones the gateway reports/);
    for (const bad of [{ count: 0, sha256: "b".repeat(64) }, { count: 101, sha256: "B".repeat(64) }, { ...allFiles!, note: "x" }]) expect(run({ allFiles: bad })).toThrow(/an invalid hash over its files/);
    expect(run({ files: [], allFiles: undefined })).toThrow(/no list of files/);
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
    expect(() => ok(index(5, []))).toThrow(/oo\/aa disappeared/);
    expect(() => ok(index(5, [{ ident: "oo/aa", revoked: null, releases: [] }]))).toThrow(/oo\/aa@1.0.0 disappeared/);
    expect(() => ok(index(5, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0", { archive: { sha256: "f".repeat(64), size: 10, at: "x" } })] }]))).toThrow(/signed data changed/);
    expect(() => ok(index(5, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), rel("2.0.0", { revoked: { at: "x", reason: "y" } })] }]))).toThrow(/arrive revoked/);
  });

  it("refuses a validity window that is not now, or longer than an index lives, and a payload from another run", () => {
    expect(() => ok(index(5, prev.mods, { issuedAt: "2026-12-20T12:00:00Z" }))).toThrow(/issuedAt/);
    expect(() => ok(index(5, prev.mods, { expiresAt: "2027-06-01T00:00:00Z" }))).toThrow(/expiresAt/);
    expect(() => ok(index(5, prev.mods, { source: { repo: "x", run: "6" } }))).toThrow(/this run/);
  });

  it("refuses a mod or a release listed twice: a launcher reads the first one", () => {
    const changed = rel("1.0.0", { archive: { sha256: "f".repeat(64), size: 10, at: "x" } });
    expect(() => ok(index(5, [{ ident: "oo/aa", revoked: null, releases: [changed] }, ...prev.mods]))).toThrow(/oo\/aa is listed twice/);
    expect(() => ok(index(5, [{ ident: "oo/aa", revoked: null, releases: [changed, rel("1.0.0")] }]))).toThrow(/oo\/aa@1.0.0 is listed twice/);
  });

  it("lifts or changes a signed revocation only when the gateway reports a newer overturn by two admins", () => {
    const revoked = { at: "2026-12-20T00:00:00Z", reason: "malware" };
    const before = index(4, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0", { revoked })] }, { ident: "oo/bb", revoked, releases: [rel("1.0.0")] }]);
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
    const next = index(5, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), rel("1.1.0")] }]);
    expect(() => ok(next, { state: stateOf(prev.mods) })).toThrow(/oo\/aa@1.1.0: not what the gateway approved/);
    expect(() => ok(next, { state: stateOf(next.mods, { review: null }) })).toThrow(/not what the gateway approved/);
    expect(() => ok(next, { state: stateOf(next.mods, { archive: { sha256: "e".repeat(64), size: 10, at: "x" } }) })).toThrow(/not what the gateway approved/);
  });

  it("takes an 18+ mark, on or off, only when the gateway reports it, and not many at once", () => {
    const many = (adult: boolean) => Array.from({ length: 6 }, (_, i) => ({ ident: `oo/m${i}`, revoked: null, ...(adult ? { adult: true as const } : {}), releases: [rel("1.0.0")] }));
    const state = (adult: boolean, others = adult): State => ({ mods: stateOf(many(false)).mods.map((m, i) => ({ ...m, adult: i ? others : adult })) });
    for (const on of [true, false]) {
      const next = many(!on).map((m, i) => (i ? m : many(on)[0]!));
      expect(() => checkSuccessor(index(4, many(!on)), index(5, next), { now, state: state(on, !on) })).not.toThrow();
      expect(() => checkSuccessor(index(4, many(!on)), index(5, next), { now, state: state(!on) })).toThrow(/oo\/m0: the 18\+ mark is not what the gateway reports/);
      expect(() => checkSuccessor(index(4, many(!on)), index(5, many(on)), { now, state: state(on) })).toThrow(/6 18\+ mark changes/);
      expect(() => checkSuccessor(index(4, []), index(5, many(on)), { now, state: state(!on) })).toThrow(/18\+ mark/);
    }
  });

  it("keeps the mass-change limits unless a maintainer lifted them", () => {
    const many = index(5, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), ...Array.from({ length: 21 }, (_, i) => rel(`2.0.${i}`))] }]);
    expect(() => ok(many)).toThrow(/21 new releases/);
    expect(() => ok(many, { limits: { maxNewRevocations: 5, maxNewReleases: 20, maxLifted: 5, maxMarkChanges: 5, allowMassChange: true } })).not.toThrow();
  });

  it("signs no revocation the gateway does not report, and leaves none out", () => {
    const revoked = { at: "2026-12-22T11:00:00Z", reason: "malware" };
    const plain = prev.mods, badMod = [{ ...plain[0]!, revoked }], badRelease = [{ ...plain[0]!, releases: [rel("1.0.0", { revoked })] }];
    const unsigned = [...plain, { ident: "oo/new", revoked, releases: [] }];
    for (const real of [badMod, badRelease, unsigned]) {
      expect(() => ok(index(5, real))).not.toThrow();
      expect(() => ok(index(5, real), { state: stateOf(plain) }), "made up").toThrow(/not what the gateway reports|does not report this mod/);
      expect(() => ok(index(5, plain), { state: stateOf(real) }), "left out").toThrow(/not what the gateway reports|is left out/);
    }
    expect(() => ok(index(5, badMod), { state: stateOf([{ ...plain[0]!, revoked: { ...revoked, reason: "other" } }]) })).toThrow(/not what the gateway reports/);
    // allow_mass_change lifts the limits, not this
    expect(() => ok(index(5, badMod), { state: stateOf(plain), limits: { maxNewRevocations: 5, maxNewReleases: 20, maxLifted: 5, maxMarkChanges: 5, allowMassChange: true } })).toThrow(/not what the gateway reports/);
  });

  it("keeps a signed revocation the gateway forgot, and lifts one that two admins overturned", () => {
    const revoked = { at: "2026-12-20T00:00:00Z", reason: "malware" }, overturned = { at: "2026-12-21T00:00:00Z", askedBy: "chief", approvedBy: "boss" };
    const before = index(4, [{ ident: "oo/aa", revoked, releases: [rel("1.0.0")] }]);
    const check = (state: State) => () => checkSuccessor(before, index(5, before.mods), { now, run: "7", state });
    const forgot = stateOf(prev.mods);
    expect(check(forgot)).not.toThrow();
    expect(check({ mods: [{ ...forgot.mods[0]!, overturned }] })).toThrow(/overturned is not lifted/);
  });

  it("refuses an 18+ mark or a withdrawal that is not the gateway's, also when the payload changes nothing", () => {
    const mod = prev.mods[0]!, marked = [{ ...mod, adult: true as const }], withdrawn = [{ ...mod, releases: [rel("1.0.0", { withdrawn: true })] }];
    const state = (adult: boolean): State => ({ mods: stateOf(prev.mods).mods.map((m) => ({ ...m, adult })) });
    expect(() => checkSuccessor(prev, index(5, prev.mods), { now, state: state(true) })).toThrow(/18\+ mark is not what/);
    expect(() => checkSuccessor(index(4, marked), index(5, marked), { now, state: state(false) })).toThrow(/18\+ mark is not what/);
    expect(() => ok(index(5, prev.mods), { state: stateOf(withdrawn) })).toThrow(/oo\/aa@1.0.0: withdrawn is not what/);
    expect(() => ok(index(5, withdrawn), { state: stateOf(prev.mods) })).toThrow(/withdrawn is not what/);
    const added = [{ ...mod, releases: [rel("1.0.0"), rel("1.1.0", { withdrawn: true })] }];
    expect(() => ok(index(5, added), { state: stateOf([{ ...mod, releases: [rel("1.0.0"), rel("1.1.0")] }]) })).toThrow(/oo\/aa@1.1.0: withdrawn is not what/);
  });

  it("refuses signed entries the gateway no longer reports", () => {
    expect(() => ok(index(5, prev.mods), { state: { mods: [] } })).toThrow(/does not report this mod/);
    expect(() => ok(index(5, prev.mods), { state: { mods: [{ ident: "oo/aa", revoked: null, releases: [] }] } })).toThrow(/does not report this release/);
  });

  it("refuses names that are not one, and puts nothing of them into the error", () => {
    const hostile = "x\n::error::hi";
    const bad = [hostile, "o/a", "OO/aa", "oo/aa\n", ["oo/aa"] as unknown as string, undefined as unknown as string];
    const errorOf = (f: () => void) => { try { f(); } catch (e) { return (e as Error).message; } return "not refused"; };
    for (const ident of bad) {
      const next = index(5, [...prev.mods, { ident, revoked: null, releases: [] }]);
      expect(errorOf(() => ok(next))).toBe("mod 2 of the payload has an invalid name");
    }
    const next = index(5, [{ ...prev.mods[0]!, releases: [rel("1.0.0"), rel(hostile)] }]);
    expect(errorOf(() => ok(next))).toBe("release 2 of oo/aa has an invalid name");
    expect(errorOf(() => ok(index(hostile as unknown as number, prev.mods)))).toBe("seq NaN does not follow the previous index (4)");
    const twice = { ident: hostile, revoked: null, releases: [] };
    expect(errorOf(() => ok(index(5, prev.mods), { state: { mods: [...stateOf(prev.mods).mods, twice, twice] } }))).toBe("not refused");
  });

  it("refuses a payload a launcher could not read, or with a field nobody writes", () => {
    const with2 = (over: object) => index(5, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), { ...rel("1.1.0"), ...over } as Release] }]);
    const f = (path: string, sha = "b".repeat(64), size: unknown = 2) => ({ path, sha256: sha, size });
    const bad: [string, object][] = [
      ["hash that is none", { files: [f("pack.json", "zz")] }], ["upper case hash", { files: [f("pack.json", "B".repeat(64))] }], ["size that is none", { files: [f("pack.json", undefined, -1)] }],
      ["order", { files: [f("b"), f("a")] }], ["repeated file", { files: [f("a"), f("a")] }], ["emoji order", { files: [f("\u{1F600}"), f("\uFF01")] }],
      ["no files", { files: [] }], ["allFiles", { allFiles: { count: 0, sha256: "a".repeat(64) } }], ["authorSig", { authorSig: "x" }], ["createdAt", { createdAt: "x" }],
      ["checkRun", { review: { ...rel("1").review, checkRun: "javascript:alert(1)" } }], ["checkRun type", { review: { ...rel("1").review, checkRun: 5 } }], ["builds", { builds: [1] }], ["withdrawn", { withdrawn: 1 }],
    ];
    for (const [what, over] of bad) {
      const next = with2(over);
      // even when the gateway and the hash job say the same
      expect(() => ok(next), what).toThrow(/release 2 of oo\/aa has /);
    }
    expect(() => ok(with2({ files: [f("\uFF01"), f("\u{1F600}")] }))).not.toThrow();
    // the launcher reads "nsfw" as another name of "adult"
    for (const over of [{ nsfw: true }, { adult: false }, { x: 1 }]) expect(() => ok(index(5, [{ ...prev.mods[0]!, ...over } as never])), JSON.stringify(over)).toThrow(/oo\/aa has unknown, missing or invalid fields/);
    expect(() => ok({ ...index(5, prev.mods), extra: 1 } as never)).toThrow(/not an index payload/);
    // Date.parse takes these; the launcher does not
    for (const issuedAt of ["Tue, 22 Dec 2026 12:00:00 GMT", "2026-12-22T13:00:00+01:00", "2026-12-22T12:00Z"]) expect(() => ok(index(5, prev.mods, { issuedAt }))).toThrow(/must be UTC timestamps/);
    expect(() => ok(index(5, prev.mods), { repo: "y" })).toThrow(/another repository/);
  });

  it("takes the files of a new release only as the gateway listed them and the hash job hashed them", () => {
    const code = { path: "a.dll", sha256: "c".repeat(64), size: 5 }, manifest = rel("1").files[0]!;
    const next = (files: Release["files"]) => index(5, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", { files })] }]);
    const honest = next([code, manifest]);
    const o = { state: stateOf(honest.mods), hashes: hashesOf(honest.mods) };
    expect(() => ok(honest, o)).not.toThrow();
    expect(() => ok(next([manifest]), o), "code left out").toThrow(/oo\/aa@1.1.0: its files are not the ones the gateway reports/);
    expect(() => ok(next([{ ...code, size: 6 }, manifest]), o)).toThrow(/not the ones the gateway reports/);
    expect(() => ok(next([{ ...code, sha256: "d".repeat(64) }, manifest]), o)).toThrow(/not the ones the hash job got/);
    expect(() => ok(honest, { ...o, hashes: {} })).toThrow(/not the ones the hash job got/);
    expect(() => ok(honest, { ...o, hashes: { "oo/aa@1.1.0": { archive: "e".repeat(64), files: [code, manifest] } } })).toThrow(/not the ones the hash job got/);
    // what was signed before needs no hashes: it may not change at all
    expect(() => ok(index(5, prev.mods), { hashes: {} })).not.toThrow();
  });

  it("accepts what the build job makes of the gateway's state: an added release, and lifted revocations", async () => {
    const revoked = { at: "2026-12-20T00:00:00Z", reason: "malware" }, overturned = { at: "2026-12-21T00:00:00Z", askedBy: "chief", approvedBy: "boss" };
    const before = index(4, [{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0", { revoked })] }, { ident: "oo/empty", revoked, releases: [] }]);
    const state = stateOf([{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0"), rel("1.1.0")] }, { ident: "oo/empty", revoked: null, releases: [] }]);
    state.mods[0]!.releases[0]!.overturned = overturned;
    state.mods[1]!.overturned = overturned;
    const { payload, lifted, added } = await buildIndex({ previous: before, state, now, run: "7", repo: "x", fetch: async (r) => ({ archive: r.archive, files: rel(r.rev).files, checksPassed: true }) });
    expect([lifted, added]).toEqual([["oo/aa@1.0.0", "oo/empty"], ["oo/aa@1.1.0"]]);
    expect(() => checkSuccessor(before, payload, { now, run: "7", state })).not.toThrow();
  });

  it("signs on when the gateway reports a field the index does not have, and leaves the field out", async () => {
    const revoked = { at: "2026-12-22T11:00:00Z", reason: "malware", by: "chief" };
    const state = stateOf([{ ident: "oo/aa", revoked: null, releases: [rel("1.0.0", { revoked }), rel("1.1.0")] }, { ident: "oo/bb", revoked: { ...revoked, ref: "r-1" }, releases: [] }]);
    Object.assign(state.mods[0]!.releases[1]!.archive, { mirror: "x" });
    const { payload } = await buildIndex({ previous: prev, state, now, run: "7", repo: "x", fetch: async (r) => ({ archive: r.archive, files: rel("x").files, checksPassed: true }) });
    expect(payload.mods.map((m) => m.revoked)).toEqual([null, { at: revoked.at, reason: "malware", ref: "r-1" }]);
    expect(payload.mods[0]!.releases[0]!.revoked).toEqual({ at: revoked.at, reason: "malware" });
    expect(Object.keys(payload.mods[0]!.releases[1]!.archive).sort()).toEqual(["at", "sha256", "size"]);
    expect(() => ok(payload, { state })).not.toThrow();
    // what the index does have still has to match
    payload.mods[1]!.revoked!.reason = "other";
    expect(() => ok(payload, { state })).toThrow(/not what the gateway reports/);
  });

  it("signs a payload whose build took long: the time is that of the signing", () => {
    const slow = index(5, prev.mods, { issuedAt: "2026-12-22T09:00:00Z", expiresAt: "2027-01-05T09:00:00Z" });
    expect(() => ok(slow)).toThrow(/issuedAt/);
    const signed = issuedNow(slow, now);
    expect([signed.issuedAt, signed.expiresAt]).toEqual(["2026-12-22T12:00:00Z", "2027-01-05T12:00:00Z"]);
    expect(() => ok(signed)).not.toThrow();
  });
});
