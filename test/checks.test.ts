import { zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { hashPack } from "../scripts/lib/archive.js";
import { runChecks, sha256 } from "../scripts/lib/checks.js";

const enc = (s: string) => new TextEncoder().encode(s);
const dll = enc("MZ fake");
function v2(over: Record<string, unknown> = {}) {
  return {
    schema: 2, ident: "nova/dusk", title: "Dusk", rev: "1.0.0", blurb: "Lighting by Nova Ridge.", credits: [{ who: "Nova Ridge", role: "author" }], licence: "MIT",
    class: "plugin", target: { game: "horizon", builds: ["1.0.2.1"] }, place: [{ src: "native/", dest: "game:/horizon/plugins/dusk/" }],
    entry: [{ file: "native/dusk.dll", kind: "pulse" }], permissions: ["hook"],
    source: { repo: "https://github.com/nova/dusk", commit: "c".repeat(40), build: { toolchain: "msvc", command: "build", reproducible: false, attestation: "github", workflow: ".github/workflows/release.yml", outputs: [{ file: "native/dusk.dll", sha256: sha256(dll) }] } },
    ...over,
  };
}
const pack = (m: unknown, extra: Record<string, Uint8Array> = {}) => hashPack(zipSync({ "pack.json": enc(JSON.stringify(m)), "native/dusk.dll": dll, ...extra }));

describe("release checks", () => {
  it("pass a correct schema 2 pack and list the outputs whose attestation must be verified", () => {
    const r = runChecks(pack(v2()), { ident: "nova/dusk", rev: "1.0.0" });
    expect(r.errors).toEqual([]);
    expect(r.attest).toEqual([{ file: "native/dusk.dll", sha256: sha256(dll), workflow: ".github/workflows/release.yml", repo: "https://github.com/nova/dusk" }]);
  });
  it("fail on an output hash mismatch, unlisted code, a wrong release, and manifest errors", () => {
    const codes = (p: ReturnType<typeof pack>, ident = "nova/dusk") => runChecks(p, { ident, rev: "1.0.0" }).errors.map((e) => e.code);
    const wrongHash = v2();
    (wrongHash.source as { build: { outputs: { sha256: string }[] } }).build.outputs[0]!.sha256 = "0".repeat(64);
    expect(codes(pack(wrongHash))).toEqual(["output_hash"]);
    expect(codes(pack(v2(), { "native/helper.exe": enc("MZ") }))).toEqual(["unlisted_code"]);
    expect(codes(pack(v2()), "nova/other")).toEqual(["ident_mismatch"]);
    expect(codes(pack(v2({ licence: "CC-BY-4.0" })))).toEqual(["code_licence"]);
  });
  it("fail on file names and place targets Windows cannot store, which the launcher would refuse", () => {
    const codes = (p: ReturnType<typeof pack>) => runChecks(p, { ident: "nova/dusk", rev: "1.0.0" }).errors.map((e) => e.code);
    expect(codes(pack(v2(), { "files/aux.txt": enc("x") }))).toEqual(["unsafe_path"]);
    expect(codes(pack(v2(), { "files/a:b.txt": enc("x") }))).toEqual(["unsafe_path"]);
    expect(codes(pack(v2(), { "files/notes.": enc("x") }))).toEqual(["unsafe_path"]);
    expect(codes(pack(v2({ place: [{ src: "native/", dest: "game:/horizon/plugins/dusk./" }] })))).toContain("schema");
    expect(codes(pack(v2(), { "files/auxiliary.txt": enc("x") }))).toEqual([]);
  });
  it("flag schema 1 packs with code and review notes for the reviewer", () => {
    const { schema: _s, source: _src, permissions: _p, ...v1 } = v2();
    expect(runChecks(pack(v1), { ident: "nova/dusk", rev: "1.0.0" }).flags.map((f) => f.code)).toEqual(["no_source_v1"]);
    expect(runChecks(pack(v2({ features: { network: true } })), { ident: "nova/dusk", rev: "1.0.0" }).flags.map((f) => f.code)).toEqual(["network_declared"]);
  });
});
