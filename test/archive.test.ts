import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { PACK_LIMITS, hashPack, readCapped } from "../scripts/lib/archive.js";
import { hashZip } from "../scripts/lib/hash.js";
import { runChecks } from "../scripts/lib/checks.js";
import { nameProblems } from "../scripts/lib/zip-names.js";

const enc = (s: string) => new TextEncoder().encode(s);

describe("hashPack limits (the gateway's upload limits)", () => {
  it("opens an ordinary pack", () => {
    const h = hashPack(zipSync({ "pack.json": enc("{}"), "files/a.txt": enc("hello") }));
    expect(h.files.map((f) => f.path)).toEqual(["files/a.txt", "pack.json"]);
  });

  it("refuses a zip bomb before inflating it", () => {
    const bomb = zipSync({ "pack.json": enc("{}"), "big.bin": new Uint8Array(4 * 1024 * 1024) }, { level: 9 });
    expect(() => hashPack(bomb)).toThrow(/compressed too far/);
  });

  it("refuses too many entries and too much unpacked data", () => {
    const many = zipSync(Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`f${i}.txt`, enc("x")])));
    expect(() => hashPack(many, { ...PACK_LIMITS, entries: 5 })).toThrow(/more than 5 entries/);
    const two = zipSync({ "a.txt": enc("x".repeat(600)), "b.txt": enc("y".repeat(600)) }, { level: 0 });
    expect(() => hashPack(two, { ...PACK_LIMITS, unpackedBytes: 1000 })).toThrow(/larger than 1000 bytes when unpacked/);
    expect(() => hashPack(two, { ...PACK_LIMITS, entryBytes: 500 })).toThrow(/a.txt is larger than 500 bytes/);
  });
});

describe("hashPack names and links", () => {
  // A zip with two entries of one name, built by hand: zipSync takes an object, which cannot hold a name twice.
  const twice = () => {
    const one = zipSync({ "a.txt": enc("first") }, { level: 0 }), two = zipSync({ "a.txt": enc("other") }, { level: 0 });
    const local = (z: Uint8Array) => z.subarray(0, new DataView(z.buffer, z.byteOffset).getUint32(z.length - 6, true));
    const central = (z: Uint8Array) => z.subarray(new DataView(z.buffer, z.byteOffset).getUint32(z.length - 6, true), z.length - 22);
    const l1 = local(one), l2 = local(two), c1 = central(one), c2 = new Uint8Array(central(two));
    new DataView(c2.buffer).setUint32(42, l1.length, true); // the second entry's local header comes after the first
    const end = new Uint8Array(22), dv = new DataView(end.buffer);
    dv.setUint32(0, 0x06054b50, true); dv.setUint16(8, 2, true); dv.setUint16(10, 2, true);
    dv.setUint32(12, c1.length + c2.length, true); dv.setUint32(16, l1.length + l2.length, true);
    const out = new Uint8Array(l1.length + l2.length + c1.length + c2.length + 22);
    let at = 0;
    for (const p of [l1, l2, c1, c2, end]) (out.set(p, at), (at += p.length));
    return out;
  };

  it("refuses an entry that is in the pack twice", () => {
    expect(() => hashPack(twice())).toThrow(/twice/);
  });

  it("refuses __proto__ and links", () => {
    expect(() => hashPack(zipSync(Object.fromEntries([["__proto__", enc("x")]])))).toThrow(/not an allowed name/);
    const link = zipSync({ "l": [enc("target"), { os: 3, attrs: 0o120777 << 16 }] } as never);
    expect(() => hashPack(link)).toThrow(/is a link/);
  });
});

describe("download size", () => {
  it("stops reading a body as soon as it is too big", async () => {
    let pulled = 0;
    const body = new ReadableStream<Uint8Array>({ pull(c) { pulled++; c.enqueue(new Uint8Array(1024)); if (pulled > 50) c.close(); } });
    await expect(readCapped(new Response(body), 4096)).rejects.toThrow(/larger than 4096/);
    expect(pulled).toBeLessThan(10);
    expect((await readCapped(new Response(new Uint8Array(100)), 4096)).byteLength).toBe(100);
  });

  it("lists files by UTF-8 bytes, as the launcher wants them", () => {
    const names = ["pack.json", "\u{1F600}.png", "\uFF01.png", "Z.txt", "a.txt"];
    expect(hashPack(zipSync(Object.fromEntries(names.map((n) => [n, enc("x")])))).files.map((f) => f.path)).toEqual(["Z.txt", "a.txt", "pack.json", "\uFF01.png", "\u{1F600}.png"]);
  });
});

describe("file names a zip does not mark as UTF-8", () => {
  /** The same zip without the mark on any entry. */
  const unmark = (zip: Uint8Array) => {
    const b = zip.slice(), v = new DataView(b.buffer);
    for (let i = 0; i + 4 <= b.length; i++) {
      const sig = v.getUint32(i, true), at = sig === 0x04034b50 ? i + 6 : sig === 0x02014b50 ? i + 8 : 0;
      if (at) v.setUint16(at, v.getUint16(at, true) & ~0x800, true);
    }
    return b;
  };
  it("are noticed, because every reader guesses them in its own way", () => {
    const accents = zipSync({ "art/a.txt": enc("a"), "art/żółw.txt": enc("b") }, { comment: "x" } as object), plain = zipSync({ "art/a.txt": enc("a") });
    expect(hashPack(accents).nameProblems).toEqual([]);
    expect(hashPack(unmark(accents)).nameProblems[0]?.code).toBe("names_not_utf8");
    expect(hashPack(unmark(plain)).nameProblems).toEqual([]);
    expect(nameProblems(unmark(accents))[0]?.path).toBe("art/żółw.txt"); // which file
    expect(runChecks(hashPack(unmark(accents)), { ident: "a/b", rev: "1.0.0" }).errors.map((e) => e.code)).toContain("names_not_utf8");
    expect(runChecks(hashPack(accents), { ident: "a/b", rev: "1.0.0" }).errors.map((e) => e.code)).not.toContain("names_not_utf8");
  });
});

describe("names the launcher would not install, or another program reads differently", () => {
  const code = (names: string[]) => hashPack(zipSync(Object.fromEntries(names.map((n) => [n, n.endsWith("/") ? new Uint8Array() : enc("x")])))).nameProblems[0]?.code ?? null;
  it("are refused by the launcher's own rules, folders included", () => {
    for (const n of ["./a.txt", "a/./b", "../a", "a//b", "/a", "a\\b", "COM².txt", "a/lpt0", "CONIN$", "conout$.log", "nul .txt", "x.bat.", "aux/", "a/b?", "a\u0001"]) expect(code([n]), n).toBe("unsafe_path");
    for (const n of ["a/com10", "console.txt", "nul_x", "a/com⁴", "x nul.txt", "art/", ".hidden", "żółw 🎮.txt"]) expect(code([n]), n).toBeNull();
  });
  it("are refused when they are too long or too deep, before they take any memory", () => {
    expect(code(["a/".repeat(64) + "f"])).toBeNull();
    expect(code(["a/".repeat(65) + "f"])).toBe("long_name");
    expect(code(["a".repeat(1024)])).toBeNull();
    expect(code(["a".repeat(1025)])).toBe("long_name");
    const deep = zipSync(Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`${i}/${"a/".repeat(32_000)}f`, enc("x")]))), started = performance.now();
    expect(nameProblems(deep)[0]).toMatchObject({ code: "long_name", path: `0/${"a/".repeat(39)}…` }); // enough to find the file
    expect(performance.now() - started).toBeLessThan(1000);
  });
  it("are refused when Windows takes two of them for one", () => {
    expect(code(["A.txt", "a.txt"])).toBe("same_name");
    expect(code(["Art/", "art/"])).toBe("same_name");
    expect(code(["x", "X/y"])).toBe("same_name");
    expect(hashPack(zipSync({ art: enc("x"), "Art/ReadMe.txt": enc("x") })).nameProblems[0]?.path).toBe("Art/ReadMe.txt"); // as the creator wrote it
    expect(code(["Art/x", "art/y", "art/"])).toBeNull(); // one folder, two files
  });
  it("are refused when the zip hides a second name for a file", () => {
    const second = (name: string) => new Uint8Array([1, 0, 0, 0, 0, ...enc(name)]);
    const zip = (name: string) => zipSync({ "a.txt": [enc("x"), { extra: { 0x7075: second(name) } }] });
    expect(hashPack(zip("evil.bat")).nameProblems[0]).toMatchObject({ code: "hidden_name", path: "a.txt" });
    expect(hashPack(zip("a.txt")).nameProblems).toEqual([]);
    // another name in the header before the data than in the list at the end
    const b = zipSync({ "a.txt": enc("x") }); b.set(enc("b"), 30);
    expect(hashPack(b).nameProblems[0]?.code).toBe("hidden_name");
  });
  it("are refused with a password on a file, which the hash job could not open", () => {
    for (const sig of [0x04034b50, 0x02014b50]) {
      const b = zipSync({ "a.txt": enc("x") }), v = new DataView(b.buffer, b.byteOffset, b.length);
      for (let i = 0; i + 4 <= b.length; i++) if (v.getUint32(i, true) === sig) b[i + (sig === 0x04034b50 ? 6 : 8)]! |= 1;
      expect(nameProblems(b)[0]).toMatchObject({ code: "encrypted", path: "a.txt" });
    }
  });
  it("are all reported at once, up to 20", () => {
    const three = nameProblems(zipSync({ "aux.txt": enc("x"), "ok.txt": enc("x"), "OK.txt": enc("x"), "x": enc("x"), "x/y": enc("x") }));
    expect(three.map((p) => [p.code, p.path])).toEqual([["unsafe_path", "aux.txt"], ["same_name", "OK.txt"], ["same_name", "x/y"]]);
    const many = nameProblems(zipSync(Object.fromEntries(Array.from({ length: 30 }, (_, i) => [`${i}/nul`, enc("x")]))));
    expect(many).toHaveLength(21);
    expect(many[20]).toEqual({ code: "more_names", message: "and 10 more problems with names" });
  });
  it("are refused when the zip has something before it or in between", () => {
    const zip = zipSync({ "a.txt": enc("x") });
    expect(nameProblems(new Uint8Array([...enc("junk"), ...zip]))[0]?.code).toBe("zip_layout");
    expect(nameProblems(enc("not a zip, but long enough to look at"))[0]?.code).toBe("zip_layout");
    expect(nameProblems(new Uint8Array([...zip, ...enc("junk")]))[0]?.code).toBe("zip_layout");
    const comment = new Uint8Array([...zip, ...enc("hello")]); comment[zip.length - 2] = 5;
    expect(nameProblems(comment)).toEqual([]); // the zip's own comment is no junk
    for (let n = 0; n < zip.length; n++) expect(() => nameProblems(zip.slice(0, n))[0]).not.toThrow();
  });
});

describe("the hash job's own zip reader", () => {
  const read = (bytes: Uint8Array) => {
    const dir = mkdtempSync(join(tmpdir(), "zip-")), file = join(dir, "p");
    writeFileSync(file, bytes);
    try { return hashZip(file); }
    finally { rmSync(dir, { recursive: true }); }
  };
  it("gets what fflate gets from an ordinary pack, and refuses links", () => {
    const text = (s: string) => new TextEncoder().encode(s);
    const zip = zipSync({ "pack.json": text("{}"), "art/": new Uint8Array(), "art/żółw 🎮.txt": text("x".repeat(5000)), "art/empty": new Uint8Array(), "art/stored": [text("abc"), { level: 0 }] });
    expect(read(zip)).toEqual(hashPack(zip).files);
    expect(read(zip)).toHaveLength(4);
    expect(() => read(zipSync({ "a": [text("/etc/passwd"), { os: 3, attrs: 0o120777 << 16 }] }))).toThrow();
    expect(() => read(text("not a zip"))).toThrow();
  });
});
