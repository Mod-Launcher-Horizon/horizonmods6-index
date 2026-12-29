import { describe, expect, it } from "vitest";
import { fitReport } from "../scripts/lib/report.js";

const size = (r: unknown) => Buffer.byteLength(JSON.stringify(r));
const finding = (path = "a.exe") => ({ code: "unlisted_code", message: "a program", path });

describe("the report for the gateway (64 KiB, 200 errors, 200 flags)", () => {
  it("is left as it is when it fits", () => {
    const r = { at: "x", errors: [finding()], flags: [], files: [{ path: "a.exe" }] };
    expect(fitReport(r)).toEqual(r);
  });
  it("says how many findings it leaves out, and is never empty of errors", () => {
    const r = fitReport({ errors: Array.from({ length: 500 }, () => finding()), flags: [], files: [] });
    expect(r.errors).toHaveLength(200);
    expect(r.errors.at(-1)).toEqual({ code: "more", message: "and 301 more" });
  });
  it("fits with very long names in it", () => {
    const long = "ż".repeat(512);
    const r = fitReport({ errors: Array.from({ length: 150 }, () => finding(long)), flags: [finding(long)], files: Array.from({ length: 10_000 }, () => ({ path: long })) });
    expect(size(r)).toBeLessThanOrEqual(60 * 1024);
    expect(r.errors.length).toBeGreaterThan(20);
    expect(r.flags).toHaveLength(1);
  });
});

describe("a report with a very long note", () => {
  it("keeps every other note, with what was not scanned first", () => {
    const r = fitReport({ errors: [], flags: [{ code: "static_urls", message: `web ${"a".repeat(100_000)}` }, { code: "closed_source", message: "c" }, { code: "yara_unavailable", message: "y" }] });
    expect((r.flags as { code: string; message: string }[]).map((f) => f.code)).toEqual(["yara_unavailable", "closed_source", "static_urls"]);
    expect((r.flags as { message: string }[])[2]!.message.length).toBeLessThanOrEqual(400);
  });
});
