import { describe, expect, it } from "vitest";
import type { IndexPayload } from "../scripts/lib/canon.js";
import { type Fetched, GuardError, type State, type StateRelease, buildIndex } from "../scripts/lib/build.js";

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

  it("guard 2: signed entries never disappear, and revocation is one-way", async () => {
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
});
