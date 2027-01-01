import { describe, expect, it } from "vitest";
import { elfImports, peImports, readProgram } from "../scripts/lib/programs.js";
import { releasesToScan, scanOrder } from "../scripts/lib/rescan.js";
import { yaraFindings } from "../scripts/lib/yara.js";

/** A small PE32+ with one section that imports `names` from `lib`. */
function pe(lib: string, names: string[], section = ".rdata"): Uint8Array {
  const b = new Uint8Array(0x1000), d = new DataView(b.buffer);
  const text = (at: number, s: string) => b.set(Buffer.from(s, "latin1"), at);
  const VA = 0x1000, RAW = 0x400, rva = (off: number) => VA + off - RAW;
  text(0, "MZ"); d.setUint32(0x3c, 0x40, true);
  d.setUint32(0x40, 0x4550, true); d.setUint16(0x46, 1, true); d.setUint16(0x54, 240, true);
  const opt = 0x58; d.setUint16(opt, 0x20b, true); d.setUint32(opt + 108, 16, true);
  d.setUint32(opt + 112 + 8, rva(RAW), true);
  const s = opt + 240; text(s, section);
  d.setUint32(s + 8, 0xc00, true); d.setUint32(s + 12, VA, true); d.setUint32(s + 16, 0xc00, true); d.setUint32(s + 20, RAW, true);
  const thunkAt = RAW + 0x100, libAt = RAW + 0x200;
  d.setUint32(RAW, rva(thunkAt), true); d.setUint32(RAW + 12, rva(libAt), true); d.setUint32(RAW + 16, rva(thunkAt), true);
  text(libAt, lib);
  names.forEach((n, i) => {
    const at = RAW + 0x300 + i * 0x40;
    d.setBigUint64(thunkAt + i * 8, BigInt(rva(at)), true);
    text(at + 2, n);
  });
  return b;
}
const codes = (b: Uint8Array, network = false) => readProgram("files/x.dll", b, network).map((f) => f.code);

describe("reading a program", () => {
  it("finds its imports", () => {
    expect(peImports(pe("KERNEL32.dll", ["CreateProcessW", "Sleep"]))).toEqual({ libs: ["kernel32.dll"], names: ["CreateProcessW", "Sleep"], packed: false, cut: false });
  });
  it("reads a section where Windows would, whatever the header's offset", () => {
    const b = pe("KERNEL32.dll", ["CreateProcessW"]);
    new DataView(b.buffer).setUint32(0x58 + 240 + 20, 0x401, true);
    expect(codes(b)).toEqual(["static_process"]);
  });
  it("notes the network only when the pack does not say so", () => {
    const b = pe("WINHTTP.dll", ["WinHttpOpen"]);
    expect(codes(b)).toEqual(["static_network"]);
    expect(codes(b, true)).toEqual([]);
  });
  it("notes starting programs, writing into processes, the registry and saved passwords", () => {
    expect(codes(pe("KERNEL32.dll", ["CreateProcessW", "WriteProcessMemory", "RegSetValueExW", "CryptUnprotectData"]))).toEqual(["static_process", "static_inject", "static_persist", "static_secrets"]);
    expect(codes(pe("KERNEL32.dll", ["Sleep", "VirtualProtect"]))).toEqual([]);
  });
  it("notes packed code, web addresses and what it cannot read", () => {
    expect(codes(pe("KERNEL32.dll", ["Sleep"], "UPX0"))).toEqual(["static_packed"]);
    const b = pe("KERNEL32.dll", ["Sleep"]);
    b.set(Buffer.from("https://evil.example/x http://schemas.microsoft.com/a", "latin1"), 0xc00);
    expect(readProgram("a.dll", b, false)).toEqual([{ code: "static_urls", message: "web addresses written in it: evil.example", path: "a.dll" }]);
    expect(codes(new Uint8Array([0x4d, 0x5a, 1, 2]))).toEqual(["static_unreadable"]);
    expect(() => elfImports(new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 1, 1]))).toThrow();
  });
  it("reads a real Linux program", async () => {
    if (process.platform !== "linux") return;
    const { readFileSync } = await import("node:fs");
    expect(elfImports(readFileSync("/bin/sh")).names.length).toBeGreaterThan(10);
  });
});

describe("the daily scan", () => {
  it("takes every release that is not revoked, withdrawn ones too", () => {
    const rel = (rev: string, revoked: unknown = null) => ({ rev, revoked, withdrawn: true, archive: { sha256: "s", at: "a" } });
    expect(releasesToScan({ index: { mods: [{ ident: "a/b", revoked: null, releases: [rel("1.0.0"), rel("1.1.0", {})] }, { ident: "c/d", revoked: {}, releases: [rel("1.0.0")] }] } })).toEqual([{ ident: "a/b", rev: "1.0.0", sha256: "s", at: "a" }]);
  });
  it("reaches every release within a few days when one run can't hold them all", () => {
    for (const [releases, perRun, days] of [[2000, 800, 4], [5000, 800, 10], [10_000, 800, 21]] as const) {
      const all = Array.from({ length: releases }, (_, i) => i), seen = new Set<number>();
      for (let day = 20_454; day < 20_454 + days; day++) for (const r of scanOrder(all, day).slice(0, perRun)) seen.add(r);
      expect(seen.size, `${releases} releases, ${perRun} a day`).toBe(releases);
    }
    expect(scanOrder([1, 2, 3], 7).sort()).toEqual([1, 2, 3]);
    expect(scanOrder([], 7)).toEqual([]);
  });
  it("turns YARA's lines into notes", () => {
    expect(yaraFindings("Hidden_PowerShell scan/files/a b.dll\nnoise\n")).toEqual([{ code: "yara_hidden_powershell", message: "matches the rule Hidden PowerShell", path: "files/a b.dll" }]);
  });
});
