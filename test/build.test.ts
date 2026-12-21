import { describe, expect, it } from "vitest";
import type { IndexPayload } from "../scripts/lib/canon.js";
import { type Fetched, GuardError, MANY_FILES, type State, type StateRelease, buildIndex, listSha256 } from "../scripts/lib/build.js";

const h = (c: string) => c.repeat(64);
const review = { approvedBy: "moda", approvedAt: "2026-12-17T09:00:00Z", checkRun: "https://github.com/o/i/actions/runs/1" };
const rel = (rev: string, sha = h("a"), over: Partial<StateRelease> = {}): StateRelease => ({
  rev, channel: "release", builds: ["1.0.2.1"], archive: { sha256: sha, size: 10, at: `github:o/r@${"c".repeat(40)}:p/${rev}.hzpack` }, files: [{ path: "pack.json", size: 2 }],
  review, revoked: null, ...over,
});
const fetchOk = async (r: StateRelease): Promise<Fetched> => ({ archive: { sha256: r.archive.sha256, size: r.archive.size }, files: [{ path: "pack.json", sha256: h("f"), size: 2 }], checksPassed: true });
const now = new Date("2026-12-17T10:00:00Z");
const build = (state: State, previous: IndexPayload | null = null, fetch = fetchOk, allowMassChange = false) =>
  buildIndex({ previous, state, now, run: "7", repo: "o/i", fetch, limits: { maxNewRevocations: 5, maxNewReleases: 20, allowMassChange } });

describe("buildIndex", () => {
  it("adds approved releases with the hashes it computed itself, and expires in 14 days", async () => {
    const { payload, added } = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] });
    expect(added).toEqual(["a/b@1.0.0"]);
    expect(payload).toMatchObject({ kind: "horizon.index", schema: 1, seq: 1, issuedAt: "2026-12-17T10:00:00Z", expiresAt: "2026-12-31T10:00:00Z" });
    expect(payload.mods[0]!.releases[0]!.files).toEqual([{ path: "pack.json", sha256: h("f"), size: 2 }]);
  });

  it("lists a release with many files by its code and one hash, so the index stays small for everyone", async () => {
    const files = Array.from({ length: MANY_FILES + 1 }, (_, i) => ({ path: i === 7 ? "native/Dusk.DLL" : `t/${String(i).padStart(4, "0")}.dds`, sha256: h("b"), size: i }));
    const state: State = { mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] };
    const of = async (n: number) => (await build(state, null, async (r) => ({ ...(await fetchOk(r)), files: files.slice(0, n) }))).payload;
    const big = (await of(MANY_FILES + 1)).mods[0]!.releases[0]!;
    expect(big.files).toEqual([files[7]]);
    expect(big.allFiles).toEqual({ count: MANY_FILES + 1, sha256: listSha256(files) });
    const small = (await of(MANY_FILES)).mods[0]!.releases[0]!;
    expect(small.files).toHaveLength(MANY_FILES);
    expect("allFiles" in small).toBe(false);
    // an entry signed with its full list stays as it was signed
    const again = await build(state, { ...(await of(1)), mods: [{ ident: "a/b", revoked: null, releases: [{ ...big, files, allFiles: undefined }] }] });
    expect(again.payload.mods[0]!.releases[0]!.files).toHaveLength(MANY_FILES + 1);
  });

  it("hashes a file list the way the launcher does (the same list and value are in its hz-index tests)", () => {
    const list = [
      { path: "pack.json", sha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", size: 2 },
      { path: "a/é.dds", sha256: "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b", size: 1 },
      { path: "a/b.dds", sha256: "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35", size: 1 },
    ];
    expect(listSha256(list)).toBe("a2f1ae780ecfe35885c48c446d8b494545e03723fe2a77e2c6f4c74692734c7f");
  });

  it("copies existing entries from the previous signed index and only increments seq when nothing changed", async () => {
    const state: State = { mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] };
    const first = (await build(state)).payload;
    let fetched = 0;
    const second = await build(state, first, async (r) => (fetched++, fetchOk(r)));
    expect(fetched).toBe(0);
    expect(second.payload.seq).toBe(2);
    expect(second.payload.mods).toEqual(first.mods);
  });

  it("refuses a new release whose download differs, or whose checks now fail, without failing the run", async () => {
    const r = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b")), rel("1.2.0", h("d"), { review: null })] }] },
      null, async (s) => s.rev === "1.0.0" ? { ...(await fetchOk(s)), archive: { sha256: h("e"), size: 10 } } : { ...(await fetchOk(s)), checksPassed: s.rev !== "1.1.0", why: "unlisted_code" });
    expect(r.added).toEqual([]);
    expect(r.refused).toEqual(["a/b@1.0.0: downloaded archive differs from the one reviewed", "a/b@1.1.0: checks failed again (unlisted_code)", "a/b@1.2.0: no approval recorded"]);
  });

  it("guard 1: a signed archive never changes", async () => {
    const prev = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] })).payload;
    await expect(build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0", h("9"))] }] }, prev)).rejects.toThrow(GuardError);
  });

  it("guard 2: signed entries never disappear, and the gateway forgetting a revocation does not lift it", async () => {
    const prev = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"))] }] })).payload;
    await expect(build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] }, prev)).rejects.toThrow(/missing/);
    const revoked = { at: "2026-12-17T11:00:00Z", reason: "malware" };
    const next = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"), { revoked })] }] }, prev)).payload;
    expect(next.mods[0]!.releases[1]!.revoked).toEqual(revoked);
    // The gateway "un-revoking" it changes nothing.
    const after = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"))] }] }, next)).payload;
    expect(after.mods[0]!.releases[1]!.revoked).toEqual(revoked);
  });

  it("guard 3: no mass revocations or mass releases without a maintainer's run", async () => {
    const mods = Array.from({ length: 6 }, (_, i) => ({ ident: `a/m${i}`, revoked: null, releases: [rel("1.0.0", h(String(i)))] }));
    const prev = (await build({ mods })).payload;
    const revokedAll: State = { mods: mods.map((m) => ({ ...m, releases: m.releases.map((r) => ({ ...r, revoked: { at: "2026-12-18T00:00:00Z", reason: "other" } })) })) };
    await expect(build(revokedAll, prev)).rejects.toThrow(/6 new revocations/);
    expect((await build(revokedAll, prev, fetchOk, true)).revoked).toHaveLength(6);
    const many: State = { mods: Array.from({ length: 21 }, (_, i) => ({ ident: `b/m${i}`, revoked: null, releases: [rel("1.0.0", h((i % 10).toString()))] })) };
    await expect(build(many)).rejects.toThrow(/21 new releases/);
  });

  it("lets one emergency mod revocation through at once", async () => {
    const prev = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] })).payload;
    const next = await build({ mods: [{ ident: "a/b", revoked: { at: "2026-12-17T12:00:00Z", reason: "malware" }, releases: [rel("1.0.0")] }] }, prev);
    expect(next.revoked).toEqual(["a/b"]);
    expect(next.payload.mods[0]!.revoked).toEqual({ at: "2026-12-17T12:00:00Z", reason: "malware" });
  });

  it("carries withdrawal both ways, unlike revocation", async () => {
    const prev = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] })).payload;
    const off = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0", h("a"), { withdrawn: true })] }] }, prev)).payload;
    expect(off.mods[0]!.releases[0]!.withdrawn).toBe(true);
    const back = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] }, off)).payload;
    expect(back.mods[0]!.releases[0]!.withdrawn).toBe(false);
  });

  it("lifts a signed revocation only when two different admins overturned it, and counts the lifts", async () => {
    const revoked = { at: "2026-12-17T11:00:00Z", reason: "malware" };
    const overturned = { at: "2026-12-18T09:00:00Z", askedBy: "chief", approvedBy: "boss" };
    const first = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"))] }, { ident: "c/d", revoked: null, releases: [rel("1.0.0", h("c"))] }] })).payload;
    const signed = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"), { revoked })] }, { ident: "c/d", revoked, releases: [rel("1.0.0", h("c"))] }] }, first)).payload;
    expect(signed.mods.map((m) => m.revoked)).toEqual([null, revoked]);
    expect(signed.mods[0]!.releases[1]!.revoked).toEqual(revoked);

    // One admin alone (asked and approved by the same handle), or no approver: still revoked.
    for (const bad of [{ ...overturned, approvedBy: "chief" }, { ...overturned, approvedBy: "" }]) {
      const r = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"), { overturned: bad })] }, { ident: "c/d", revoked: null, overturned: bad, releases: [rel("1.0.0", h("c"))] }] }, signed);
      expect(r.lifted).toEqual([]);
      expect(r.payload.mods[0]!.releases[1]!.revoked).toEqual(revoked);
      expect(r.payload.mods[1]!.revoked).toEqual(revoked);
    }
    // Reported as revoked again: the revocation stays, whatever the overturn says.
    expect((await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"), { revoked, overturned })] }, { ident: "c/d", revoked, overturned, releases: [rel("1.0.0", h("c"))] }] }, signed)).lifted).toEqual([]);

    // Two admins: lifted, the release and the mod are signed as not revoked, and nothing else changes.
    const r = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"), { overturned })] }, { ident: "c/d", revoked: null, overturned, releases: [rel("1.0.0", h("c"))] }] }, signed);
    expect(r.lifted).toEqual(["a/b@1.1.0", "c/d"]);
    expect(r.payload.mods[0]!.releases[1]).toEqual({ ...signed.mods[0]!.releases[1], revoked: null });
    expect(r.payload.mods[1]).toEqual({ ...signed.mods[1], revoked: null });
    // A lifted release can be revoked again later.
    const again = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", h("b"), { revoked })] }, { ident: "c/d", revoked: null, releases: [rel("1.0.0", h("c"))] }] }, r.payload);
    expect(again.revoked).toEqual(["a/b@1.1.0"]);
  });

  it("does not lift a later revocation with a stale overturn older than it (release and mod)", async () => {
    const revoked1 = { at: "2026-12-17T11:00:00Z", reason: "malware" };
    const overturn1 = { at: "2026-12-18T09:00:00Z", askedBy: "chief", approvedBy: "boss" };
    const revoked2 = { at: "2026-12-19T11:00:00Z", reason: "back again" };
    const fresh = { at: "2026-12-20T09:00:00Z", askedBy: "chief", approvedBy: "boss" };
    const relOf = (over: Partial<StateRelease> = {}) => [rel("1.0.0"), rel("1.1.0", h("b"), over)];
    const modsOf = (rover: Partial<StateRelease>, mover: object) =>
      ({ mods: [{ ident: "a/b", revoked: null, releases: relOf(rover) }, { ident: "c/d", revoked: null, releases: [rel("1.0.0", h("c"))], ...mover }] } as State);
    // Revoke, lift it with two admins, then revoke the same release and mod again.
    const p0 = (await build(modsOf({}, {}))).payload;
    const p1 = (await build(modsOf({ revoked: revoked1 }, { revoked: revoked1 }), p0)).payload;
    const p2 = (await build(modsOf({ overturned: overturn1 }, { overturned: overturn1 }), p1)).payload;
    expect(p2.mods[0]!.releases[1]!.revoked).toBeNull();
    expect(p2.mods[1]!.revoked).toBeNull();
    const p3 = (await build(modsOf({ revoked: revoked2 }, { revoked: revoked2 }), p2)).payload;
    expect(p3.mods[0]!.releases[1]!.revoked).toEqual(revoked2);
    expect(p3.mods[1]!.revoked).toEqual(revoked2);
    // The gateway forgets the revocation but reports only the OLD overturn (older than revoked2): nothing is lifted.
    const stale = await build(modsOf({ overturned: overturn1 }, { overturned: overturn1 }), p3);
    expect(stale.lifted).toEqual([]);
    expect(stale.payload.mods[0]!.releases[1]!.revoked).toEqual(revoked2);
    expect(stale.payload.mods[1]!.revoked).toEqual(revoked2);
    // A fresh two-admin overturn newer than revoked2 lifts both.
    const ok = await build(modsOf({ overturned: fresh }, { overturned: fresh }), p3);
    expect(ok.lifted).toEqual(["a/b@1.1.0", "c/d"]);
    expect(ok.payload.mods[0]!.releases[1]!.revoked).toBeNull();
    expect(ok.payload.mods[1]!.revoked).toBeNull();
  });

  it("guard 3 covers lifts too: more than the limit in one run needs a manual run", async () => {
    const revoked = { at: "2026-12-17T11:00:00Z", reason: "broken" };
    const overturned = { at: "2026-12-18T09:00:00Z", askedBy: "chief", approvedBy: "boss" };
    const mods = (o: object) => Array.from({ length: 6 }, (_, i) => ({ ident: `a/m${i}`, revoked: null, releases: [rel("1.0.0", h(String(i)), o)] }));
    const signed = (await build({ mods: mods({ revoked }) }, (await build({ mods: mods({}) })).payload, fetchOk, true)).payload;
    await expect(build({ mods: mods({ overturned }) }, signed)).rejects.toThrow(/6 revocations lifted/);
    expect((await build({ mods: mods({ overturned }) }, signed, fetchOk, true)).lifted).toHaveLength(6);
  });
});
