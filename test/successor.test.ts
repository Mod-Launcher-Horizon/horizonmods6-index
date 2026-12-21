import { describe, expect, it } from "vitest";
import type { IndexPayload, Release } from "../scripts/lib/canon.js";
import { checkSuccessor } from "../scripts/lib/successor.js";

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
const ok = (next: IndexPayload, o = {}) => checkSuccessor(prev, next, { now, run: "7", ...o });

describe("the sign job's own check against the previous index", () => {
  it("passes a next index that only adds, revokes or withdraws", () => {
    expect(() => ok(index(5, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0", { withdrawn: true }), rel("1.1.0")] }]))).not.toThrow();
    expect(() => ok(index(5, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0", { revoked: { at: "2026-12-22T11:00:00Z", reason: "malware" } })] }]))).not.toThrow();
  });

  it("refuses a seq that does not follow by one, and no previous index without a fresh start", () => {
    expect(() => ok(index(9, prev.mods))).toThrow(/does not follow/);
    expect(() => ok(index(4, prev.mods))).toThrow(/does not follow/);
    expect(() => checkSuccessor(null, index(1, []), { now })).toThrow(/fresh start/);
    expect(() => checkSuccessor(null, index(1, []), { now, freshStart: true })).not.toThrow();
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

  it("keeps the mass-change limits unless a maintainer lifted them", () => {
    const many = index(5, [{ ident: "o/a", revoked: null, releases: [rel("1.0.0"), ...Array.from({ length: 21 }, (_, i) => rel(`2.0.${i}`))] }]);
    expect(() => ok(many)).toThrow(/21 new releases/);
    expect(() => ok(many, { limits: { maxNewRevocations: 5, maxNewReleases: 20, maxLifted: 5, allowMassChange: true } })).not.toThrow();
  });
});
