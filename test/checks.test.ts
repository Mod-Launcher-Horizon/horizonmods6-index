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
    expect(r.attest).toEqual([{ file: "native/dusk.dll", sha256: sha256(dll), workflow: ".github/workflows/release.yml", repo: "https://github.com/nova/dusk", commit: "c".repeat(40) }]);
  });
  it("fail on an output hash mismatch, unlisted code, a wrong release, and manifest errors", () => {
    const codes = (p: ReturnType<typeof pack>, ident = "nova/dusk") => runChecks(p, { ident, rev: "1.0.0" }).errors.map((e) => e.code);
    const wrongHash = v2();
    (wrongHash.source as { build: { outputs: { sha256: string }[] } }).build.outputs[0]!.sha256 = "0".repeat(64);
    expect(codes(pack(wrongHash))).toEqual(["output_hash"]);
    expect(codes(pack(v2(), { "native/helper.exe": enc("MZ") }))).toEqual(["unlisted_code"]);
    expect(codes(pack(v2()), "nova/other")).toEqual(["ident_mismatch"]);
    // open source is the creator's choice
    expect(codes(pack(v2({ licence: "CC-BY-4.0" })))).toEqual([]);
  });
  it("fail on code for Linux and code under another name that the manifest does not list", () => {
    const elf = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]);
    const pe = new Uint8Array(0x48); pe.set([0x4d, 0x5a]); pe[0x3c] = 0x40; pe.set([0x50, 0x45, 0, 0], 0x40);
    const codes = (extra: Record<string, Uint8Array>, over = {}) => runChecks(pack(v2(over), extra), { ident: "nova/dusk", rev: "1.0.0" }).errors.map((e) => `${e.code} ${e.path}`);
    for (const name of ["native/x.so", "native/libx.so.1.2", "native/X.SO", "native/x.sh", "native/x.run", "native/x.AppImage", "native/x.desktop", "native/x.msi", "native/x.js", "native/x.HTA", "native/x.lnk", "native/x.py", "native/x.jar"]) expect(codes({ [name]: enc("x") }), name).toEqual([`unlisted_code ${name}`]);
    for (const b of [elf, pe]) expect(codes({ "native/data.bin": b })).toEqual(["unlisted_code native/data.bin"]);
    // data that only happens to begin like one, and names that only look like it
    expect(codes({ "native/a.bin": enc("MZ is how this text begins"), "native/b.bin": new Uint8Array(0x48).fill(0x5a).fill(0x4d, 0, 1), "native/also.txt": enc("x"), "native/c.sofa": enc("x"), "native/d.bin": enc("") })).toEqual([]);
    const place = [{ src: "native/", dest: "game:/horizon/plugins/dusk/" }, { src: "data.txt", dest: "game:/horizon/plugins/x.so" }];
    expect(codes({ "data.txt": enc("x") }, { place })).toEqual(["unlisted_code data.txt"]);
    // listed as an entry, it is what the reviewer looks at
    const entry = [{ file: "native/dusk.dll", kind: "pulse" }, { file: "native/dusk.so", kind: "pulse" }];
    expect(codes({ "native/dusk.so": elf }, { entry }).filter((c) => c.startsWith("unlisted"))).toEqual([]);
  });
  it("fail on files Windows reads by itself and on scripts, also when the manifest lists them", () => {
    const codes = (extra: Record<string, Uint8Array>, over = {}) => runChecks(pack(v2(over), extra), { ident: "nova/dusk", rev: "1.0.0" }).errors.map((e) => `${e.code} ${e.path}`);
    for (const name of ["native/x.url", "native/x.SCF", "native/x.library-ms", "native/x.searchConnector-ms", "native/x.theme", "native/x.chm", "native/x.msc", "native/desktop.ini"]) expect(codes({ [name]: enc("x") }), name).toEqual([`blocked_type ${name}`]);
    expect(codes({ "native/settings.ini": enc("x"), "native/my-desktop.ini": enc("x"), "native/x.url.txt": enc("x") })).toEqual([]);
    for (const to of ["x.bat", "x.lnk", "x.exe", "desktop.ini"]) expect(codes({}, { place: [{ src: "native/dusk.dll", dest: `game:/horizon/plugins/${to}` }] }), to).toContain("blocked_type native/dusk.dll");
  });
  it("fail on file names and place targets Windows cannot store, which the launcher would refuse", () => {
    const codes = (p: ReturnType<typeof pack>) => runChecks(p, { ident: "nova/dusk", rev: "1.0.0" }).errors.map((e) => e.code);
    expect(codes(pack(v2(), { "files/aux.txt": enc("x") }))).toEqual(["unsafe_path"]);
    expect(codes(pack(v2(), { "files/a:b.txt": enc("x") }))).toEqual(["unsafe_path"]);
    expect(codes(pack(v2(), { "files/notes.": enc("x") }))).toEqual(["unsafe_path"]);
    // Windows drops the dot, and it would be a script
    expect(codes(pack(v2(), { "files/x.bat.": enc("x") }))).toEqual(["unsafe_path"]);
    expect(codes(pack(v2({ place: [{ src: "native/", dest: "game:/horizon/plugins/dusk./" }] })))).toContain("schema");
    // pack.json names count too
    for (const dest of ["game:/horizon/./dusk/", "game:/horizon/COM²/", "game:/horizon/conin$/"]) expect(codes(pack(v2({ place: [{ src: "native/", dest }] }))), dest).toEqual(["unsafe_path"]);
    expect(codes(pack(v2(), { "files/auxiliary.txt": enc("x") }))).toEqual([]);
  });
  it("flag schema 1 packs with code and review notes for the reviewer", () => {
    const { schema: _s, source: _src, permissions: _p, ...v1 } = v2();
    expect(runChecks(pack(v1), { ident: "nova/dusk", rev: "1.0.0" }).flags.map((f) => f.code)).toEqual(["no_source_v1"]);
    expect(runChecks(pack(v2({ features: { network: true } })), { ident: "nova/dusk", rev: "1.0.0" }).flags.map((f) => f.code)).toEqual(["network_declared"]);
  });
});

describe("attestations", () => {
  const build = (b: Record<string, unknown>) => v2({ source: { ...v2().source, build: { ...v2().source.build, ...b } } });
  it("treat a SLSA claim, which nothing verifies yet, like no attestation: flagged for a rebuild, never listed as verified", () => {
    const r = runChecks(pack(build({ attestation: "slsa" })), { ident: "nova/dusk", rev: "1.0.0" });
    expect(r.attest).toEqual([]);
    expect(r.flags.map((f) => f.code)).toContain("needs_rebuild");
  });

  it("only send a plain repository and workflow file name on to gh", () => {
    const codes = (b: Record<string, unknown>, repo = "https://github.com/nova/dusk") =>
      runChecks(pack({ ...build(b), source: { ...build(b).source, repo } }), { ident: "nova/dusk", rev: "1.0.0" }).errors.map((e) => e.code);
    // names Windows cannot store are refused before anything else looks at them
    for (const workflow of [".*", ".github/workflows/a|b.yml"]) expect(codes({ workflow })).toEqual(["schema"]);
    expect(codes({ workflow: ".github/workflows/a$b.yml" })).toContain("attestation_source");
    expect(codes({}, "https://github.com/nova/dusk/../x")).toContain("attestation_source");
    expect(codes({})).not.toContain("attestation_source");
  });
});

