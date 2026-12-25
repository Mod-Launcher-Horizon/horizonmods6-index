import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { zipSync } from "fflate";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { PACK_LIMITS, download } from "../scripts/lib/archive.js";
import type { StateRelease } from "../scripts/lib/build.js";
import { hashReleases, hashZip } from "../scripts/lib/hash.js";

const enc = (s: string) => new TextEncoder().encode(s);
const at = (name: string) => `github:o/r@${"c".repeat(40)}:${name}`;
const todo = (...names: string[]) => names.map((n) => ({ key: `a/${n}@1.0.0`, release: { archive: { sha256: "", size: 0, at: at(n) } } as StateRelease }));
const never = new AbortController().signal;

describe("downloads", () => {
  // A real server: "slow" sends one byte and then nothing more.
  let server: Server;
  const realFetch = globalThis.fetch, realTimeout = AbortSignal.timeout.bind(AbortSignal);
  beforeAll(async () => {
    server = createServer((req, res) => {
      if (req.url!.endsWith("/slow")) res.write("x");
      else if (req.url!.endsWith("/gone")) res.writeHead(404).end();
      else res.end(Buffer.from(zipSync({ "a.txt": enc(req.url!) })));
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  });
  afterAll(() => { server.closeAllConnections(); server.close(); });
  afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });
  const local = () => vi.stubGlobal("fetch", (url: string, init: RequestInit) => realFetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}${new URL(url).pathname}`, init));

  it("give up on a host that stops sending after 60 seconds, and say so", async () => {
    local();
    const limits: number[] = [];
    vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => { limits.push(ms); return realTimeout(100); });
    await expect(download(at("slow"))).rejects.toThrow("the download was not done after 60 seconds");
    expect(limits).toEqual([60_000]);
    await expect(download(at("gone"))).rejects.toThrow(/download failed \(404\)/);
  });

  it("stop when the job's time is over: what was hashed counts, the rest waits for the next run", async () => {
    local();
    const { hashes, missed } = await hashReleases(todo("one", "slow", "two"), realTimeout(2000), 0);
    expect(Object.keys(hashes)).toEqual(["a/one@1.0.0"]);
    expect(missed.map((m) => m.key)).toEqual(["a/slow@1.0.0", "a/two@1.0.0"]);
    for (const m of missed) expect(m.why).toMatch(/no time left/);
  });

  it("start at any release, and still take each one once", async () => {
    vi.stubGlobal("fetch", async () => { throw new Error("offline"); });
    const list = todo("a", "b", "c", "d"), keys = list.map((x) => x.key);
    expect((await hashReleases(list, never, 2)).missed.map((m) => m.key)).toEqual([...keys.slice(2), ...keys.slice(0, 2)]);
    const firsts = new Set<string>();
    for (let i = 0; i < 200; i++) firsts.add((await hashReleases(list, never)).missed[0]!.key);
    expect([...firsts].sort()).toEqual(keys);
    expect(await hashReleases([], never)).toEqual({ hashes: {}, missed: [] });
  });
});

describe("the hash job's own zip reader", () => {
  const dir = mkdtempSync(join(tmpdir(), "hash-test-")), file = join(dir, "pack");
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it("has the limits of the build job's, and says which one a pack is over", () => {
    writeFileSync(file, zipSync({ "a.txt": enc("x".repeat(600)), "b.txt": enc("y".repeat(600)) }));
    expect(hashZip(file).map((f) => [f.path, f.size])).toEqual([["a.txt", 600], ["b.txt", 600]]);
    expect(() => hashZip(file, { ...PACK_LIMITS, entries: 1 })).toThrow("the pack has too many entries");
    expect(() => hashZip(file, { ...PACK_LIMITS, unpackedBytes: 1199 })).toThrow("the pack is too large when unpacked");
    expect(() => hashZip(file, { ...PACK_LIMITS, entryBytes: 599 })).toThrow("the pack is too large when unpacked");
    expect(hashZip(file, { ...PACK_LIMITS, entries: 2, unpackedBytes: 1200, entryBytes: 600 })).toHaveLength(2);
  });

  it("gives a reason in its own words for a file that is no zip", () => {
    writeFileSync(file, "::error::not a zip");
    expect(() => hashZip(file)).toThrow(/^the pack is not a zip Python can read \(BadZipFile\)$/);
  });
});
