import { zipSync } from "fflate";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { nameProblems } from "../scripts/lib/zip-names.js";
import { unpack } from "../scripts/lib/unpack.js";

const enc = (s: string) => new TextEncoder().encode(s);

/** A pack whose local header calls its one file empty, while the list at the end holds the truth. */
function blinding() {
  const zip = zipSync({ "payload.bin": enc("real content ".repeat(400)) }, { level: 9 });
  const bad = zip.slice(), v = new DataView(bad.buffer);
  for (const at of [14, 18, 22]) v.setUint32(at, 0, true);
  return bad;
}

describe("what the scanners read", () => {
  it("is what players get, whatever the local header says", () => {
    const dir = mkdtempSync(join(tmpdir(), "unpack-"));
    try {
      unpack(blinding(), dir);
      expect(readFileSync(join(dir, "payload.bin")).byteLength).toBe(13 * 400);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a pack that says two things about a file", () => {
    expect(nameProblems(blinding()).map((p) => p.code)).toEqual(["two_contents"]);
    expect(nameProblems(zipSync({ "payload.bin": enc("x") }))).toEqual([]);
    const other = zipSync({ "a.txt": enc("x".repeat(100)) }, { level: 9 }).slice();
    new DataView(other.buffer).setUint16(8, 0, true); // "stored" in one place, "deflated" in the other
    expect(nameProblems(other).map((p) => p.code)).toEqual(["two_contents"]);
  });

  it("writes nothing outside its folder", () => {
    const dir = mkdtempSync(join(tmpdir(), "unpack-"));
    try {
      expect(() => unpack(zipSync({ "../out.txt": enc("x") }), join(dir, "in"))).toThrow(/outside/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
