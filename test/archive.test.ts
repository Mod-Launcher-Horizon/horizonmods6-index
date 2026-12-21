import { zipSync } from "fflate";
import { describe, expect, it } from "vitest";
import { PACK_LIMITS, hashPack } from "../scripts/lib/archive.js";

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
