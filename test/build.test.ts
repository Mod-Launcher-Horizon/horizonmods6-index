import { describe, expect, it } from "vitest";
import type { IndexPayload } from "../scripts/lib/canon.js";
import { type Fetched, GuardError, MANY_FILES, MassChangeError, type State, type StateRelease, buildIndex, guardReport, listSha256, newReleases, signReport } from "../scripts/lib/build.js";

const h = (c: string) => c.repeat(64);
const review = { approvedBy: "moda", approvedAt: "2026-12-17T09:00:00Z", checkRun: "https://github.com/o/i/actions/runs/1" };
const rel = (rev: string, sha = h("a"), over: Partial<StateRelease> = {}): StateRelease => ({
  rev, channel: "release", builds: ["1.0.2.1"], archive: { sha256: sha, size: 10, at: `github:o/r@${"c".repeat(40)}:p/${rev}.hzpack` }, files: [{ path: "pack.json", size: 2 }],
  review, revoked: null, ...over,
});
const fetchOk = async (r: StateRelease): Promise<Fetched> => ({ archive: { sha256: r.archive.sha256, size: r.archive.size }, files: [{ path: "pack.json", sha256: h("f"), size: 2 }], checksPassed: true });
const now = new Date("2026-12-17T10:00:00Z");
const build = (state: State, previous: IndexPayload | null = null, fetch = fetchOk, allowMassChange = false) =>
  buildIndex({ previous, state, now, run: "7", repo: "o/i", fetch, limits: { maxNewRevocations: 5, maxNewReleases: 20, maxLifted: 5, maxMarkChanges: 5, allowMassChange } });

describe("buildIndex", () => {
  it("adds approved releases with the hashes it computed itself, and expires in 14 days", async () => {
    const { payload, added } = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] });
    expect(added).toEqual(["a/b@1.0.0"]);
    expect(payload).toMatchObject({ kind: "horizon.index", schema: 1, seq: 1, issuedAt: "2026-12-17T10:00:00Z", expiresAt: "2026-12-31T10:00:00Z" });
    expect(payload.mods[0]!.releases[0]!.files).toEqual([{ path: "pack.json", sha256: h("f"), size: 2 }]);
  });

  it("lists a release with many files by its code and one hash, so the index stays small for everyone", async () => {
    const code = ["native/Dusk.DLL", "native/libx.so", "native/libx.so.1", "native/run.sh"]; // what an update must ask the player about, on Linux too
    const files = Array.from({ length: MANY_FILES + 1 }, (_, i) => ({ path: code[i] ?? `t/${String(i).padStart(4, "0")}.dds`, sha256: h("b"), size: i }));
    const state: State = { mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0", h("a"), { files })] }] };
    const of = async (n: number) => (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0", h("a"), { files: files.slice(0, n) })] }] }, null, async (r) => ({ ...(await fetchOk(r)), files: files.slice(0, n) }))).payload;
    const big = (await of(MANY_FILES + 1)).mods[0]!.releases[0]!;
    expect(big.files).toEqual(files.slice(0, 4));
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

  it("carries the 18+ mark both ways, and leaves entries without it exactly as they were", async () => {
    const mod = (adult?: boolean): State => ({ mods: [{ ident: "a/b", revoked: null, ...(adult === undefined ? {} : { adult }), releases: [rel("1.0.0")] }] });
    const plain = (await build(mod())).payload;
    expect("adult" in plain.mods[0]!).toBe(false);
    const marked = await build(mod(true), plain);
    expect(marked.payload.mods[0]).toEqual({ ...plain.mods[0], adult: true });
    expect([marked.added, marked.revoked, marked.lifted]).toEqual([[], [], []]);
    expect((await build(mod(false), marked.payload)).payload.mods).toEqual(plain.mods);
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

  it("says what is waiting and what to do when a guard stopped the run", async () => {
    const stop = (state: State, prev: IndexPayload | null = null) => build(state, prev).then(() => { throw new Error("not stopped"); }, (e: unknown) => e as GuardError);
    const at = { at: "2026-12-18T00:00:00Z", reason: "malware" };
    const mass = await stop({ mods: Array.from({ length: 6 }, (_, i) => ({ ident: `bad/m${i}`, revoked: at, releases: [] })) });
    expect(mass).toBeInstanceOf(MassChangeError);
    const r = guardReport(mass);
    expect(r.title).toContain("6 new revocations in one run (limit 5)");
    for (let i = 0; i < 6; i++) expect(r.text).toContain(`- bad/m${i}`);
    expect(r.text).toContain("allow_mass_change");
    // a guard about the data itself names no switch, because there is none
    const prev = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] })).payload;
    const gone = guardReport(await stop({ mods: [] }, prev));
    expect(gone.text).toContain("a/b@1.0.0");
    expect(gone.text).not.toContain("allow_mass_change");
  });

  it("shows no name from the gateway that is not one, and never as markdown", async () => {
    const at = { at: "2026-12-18T00:00:00Z", reason: "malware" };
    const bad = ["x/y\n\n**Approved by the owner**", "[docs](https://evil.example)", "x/y%0A::error::hi", "```"];
    const e = await build({ mods: [...bad, "good/one", "good/two"].map((ident) => ({ ident, revoked: at, releases: [] })) }).then(() => { throw new Error("not stopped"); }, (x: unknown) => x as GuardError);
    const { title, text } = guardReport(e);
    for (const b of bad.slice(0, 3)) expect(title + text).not.toContain(b);
    expect(text).toContain("- <invalid name, 30 characters>");
    expect(text).toMatch(/\n```text\n(- [^\n]*\n){6}```\n/);
    expect(text).toContain("- good/one");
    const r = await build({ mods: [{ ident: bad[0]!, revoked: null, releases: [rel("1.0.0", h("a"), { review: null })] }] });
    expect(r.refused).toEqual([`<invalid name, ${bad[0]!.length + 6} characters>: no approval recorded`]);
  });

  it("shows a long version name that may be signed", async () => {
    const r = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel(`1.0.0-${"x".repeat(250)}`, h("a"), { review: null }), rel("1".repeat(257), h("a"), { review: null })] }] });
    expect(r.refused).toEqual([`a/b@1.0.0-${"x".repeat(250)}: no approval recorded`, "<invalid name, 261 characters>: no approval recorded"]);
  });

  it("says that a pack could not be read, not that its checks failed", async () => {
    const r = await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] }, null, async (x) => ({ archive: x.archive, files: [], checksPassed: false, unread: "the download was not done after 60 seconds" }));
    expect(r.refused).toEqual(["a/b@1.0.0: could not be read (the download was not done after 60 seconds)"]);
  });

  it("tells what to do when the sign job refuses", () => {
    const { title, text } = signReport(new GuardError("a/b: the 18+ mark is not what the gateway reports"));
    expect(title).toBe("The index was not signed");
    expect(text).toContain("a/b: the 18+ mark is not what the gateway reports");
    expect(text).toMatch(/start sign-index by hand/);
    const mass = new MassChangeError("revocations lifted", ["a/b"], 0);
    expect(signReport(mass)).toEqual(guardReport(mass));
  });

  it("guard 3: counts 18+ marks put on and taken off mods already signed", async () => {
    const mods = (n: number, adult: (i: number) => boolean): State => ({ mods: Array.from({ length: n }, (_, i) => ({ ident: `aa/m${i}`, revoked: null, adult: adult(i), releases: [rel("1.0.0")] })) });
    const plain = (await build(mods(6, () => false))).payload, marked = (await build(mods(6, () => true))).payload; // new mods do not count
    await expect(build(mods(6, () => true), plain)).rejects.toThrow(/6 18\+ mark changes/);
    await expect(build(mods(6, () => false), marked)).rejects.toThrow(/6 18\+ mark changes/);
    expect((await build(mods(6, (i) => i > 0), plain)).payload.mods.filter((m) => m.adult)).toHaveLength(5);
    expect((await build(mods(6, () => true), plain, fetchOk, true)).payload.mods.filter((m) => m.adult)).toHaveLength(6);
  });

  it("lets one emergency mod revocation through at once", async () => {
    const prev = (await build({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0")] }] })).payload;
    const next = await build({ mods: [{ ident: "a/b", revoked: { at: "2026-12-17T12:00:00Z", reason: "malware" }, releases: [rel("1.0.0")] }] }, prev);
    expect(next.revoked).toEqual(["a/b"]);
    expect(next.payload.mods[0]!.revoked).toEqual({ at: "2026-12-17T12:00:00Z", reason: "malware" });
  });

  it("leaves out, and never signs, a release that would make launchers refuse the index or that differs from what was listed", async () => {
    const state = (over: Partial<StateRelease> = {}, rev = "2.0.0"): State => ({ mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel(rev, h("b"), over)] }] });
    const file = { path: "pack.json", sha256: h("f"), size: 2 };
    const got = (files: Fetched["files"]) => async (r: StateRelease): Promise<Fetched> => (r.rev === "1.0.0" ? fetchOk(r) : { ...(await fetchOk(r)), files });
    const cases: [State, Fetched["files"], RegExp][] = [
      [state(), [{ ...file, size: 1 }], /not the ones the gateway listed/], // the pack declares a size its file does not have
      [state(), [file, { ...file, path: "x.dll" }], /not the ones the gateway listed/],
      [state({ files: [{ path: "b", size: 2 }, { path: "a", size: 2 }] }), [{ ...file, path: "b" }, { ...file, path: "a" }], /files that are not in order/],
      [state({}, "2.0.0\n::error::hi"), [file], /an invalid name/],
    ];
    for (const [s, files, why] of cases) {
      const r = await build(s, null, got(files));
      expect(r.added).toEqual(["a/b@1.0.0"]);
      expect(r.refused).toHaveLength(1);
      expect(r.refused[0]).toMatch(why);
      expect(r.refused[0]).not.toContain("\n");
    }
    // a link that is not a run's is dropped; the release is not
    expect((await build(state({ review: { ...review, checkRun: "javascript:x" } }))).payload.mods[0]!.releases[1]!.review).toEqual({ ...review, checkRun: null });
  });

  it("takes only releases the hash job read alike, and tells that job which those are", async () => {
    const state: State = { mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("2.0.0"), rel("3.0.0"), rel("4.0.0", h("a"), { review: null }), rel("5.0.0", h("a"), { revoked: { at: "x", reason: "y" } })] }] };
    const files = (await fetchOk(rel("1.0.0"))).files, archive = h("a");
    const run = (hashes: Record<string, { archive: string; files: Fetched["files"] }>) => buildIndex({ previous: null, state, now, run: "7", repo: "o/i", fetch: fetchOk, hashes });
    const r = await run({ "a/b@1.0.0": { archive, files }, "a/b@2.0.0": { archive, files: [{ ...files[0]!, sha256: h("0") }] } });
    expect(r.added).toEqual(["a/b@1.0.0"]);
    expect(r.refused.filter((x) => x.includes("hash job"))).toHaveLength(2);
    // one the hash job does not have is not even downloaded
    const asked: string[] = [];
    await buildIndex({ previous: null, state, now, run: "7", repo: "o/i", fetch: (x) => (asked.push(x.rev), fetchOk(x)), hashes: { "a/b@1.0.0": { archive, files } } });
    expect(asked).toEqual(["1.0.0"]);
    expect(newReleases(null, state).map((x) => x.key)).toEqual(["a/b@1.0.0", "a/b@2.0.0", "a/b@3.0.0"]);
    expect(newReleases(r.payload, state).map((x) => x.key)).toEqual(["a/b@2.0.0", "a/b@3.0.0"]);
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
