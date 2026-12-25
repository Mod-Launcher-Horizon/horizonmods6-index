// Downloads a pinned pack and hashes it: the whole archive, and every entry (sorted by path).
import { unzipSync } from "fflate";
import { createHash } from "node:crypto";
import { byPath } from "./shape.js";
import { type NameProblem, nameProblems } from "./zip-names.js";

export const MAX_PACK = 100 * 1024 * 1024;
const DOWNLOAD_MS = 60_000;
/** All downloads of one job of sign-index: what does not fit waits for the next run, a revocation does not wait for it. */
export const DOWNLOADS_MS = 5 * 60_000;
const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

/** The raw-file address for a location `<source>:<repo>@<commit>:<path>` (as the gateway's index-state writes it). */
export function rawUrl(at: string): string {
  const m = /^(github|gitlab|codeberg|radicle):(.+)@([0-9a-f]{40}):(.+)$/.exec(at);
  if (!m) throw new Error(`not a pinned repository location: ${at}`);
  const [, source, repo, commit, path] = m as unknown as [string, string, string, string, string];
  const p = path.split("/").map(encodeURIComponent).join("/");
  switch (source) {
    case "github": return `https://raw.githubusercontent.com/${repo}/${commit}/${p}`;
    // The same addresses the gateway reads at intake (gallery.ts fileUrl).
    case "gitlab": return `https://gitlab.com/api/v4/projects/${encodeURIComponent(repo)}/repository/files/${encodeURIComponent(path)}/raw?ref=${commit}`;
    case "codeberg": return `https://codeberg.org/api/v1/repos/${repo}/raw/${p}?ref=${commit}`;
    default: return `https://seed.radicle.xyz/raw/${encodeURIComponent(repo)}/${commit}/${p}`;
  }
}

export async function download(at: string, max = MAX_PACK, until?: AbortSignal): Promise<Uint8Array> {
  // The whole download: a host that sends a byte a minute must not hold up every revocation in the run.
  const one = AbortSignal.timeout(DOWNLOAD_MS);
  try {
    const res = await fetch(rawUrl(at), { signal: until ? AbortSignal.any([one, until]) : one });
    if (!res.ok) throw new Error(`download failed (${res.status}) for ${at}`);
    return await readCapped(res, max);
  } catch (e) {
    if (until?.aborted) throw new Error("this run had no time left to download it; the next one tries again");
    if (one.aborted) throw new Error(`the download was not done after ${DOWNLOAD_MS / 1000} seconds`);
    throw e;
  }
}

/** Reads a response body, stopping as soon as it passes `max` bytes instead of holding all of it first. */
export async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  if (Number(res.headers.get("content-length") ?? 0) > max) throw new Error(`pack larger than ${max} bytes`);
  const parts: Uint8Array[] = [];
  let size = 0;
  if (res.body) for await (const part of res.body as unknown as AsyncIterable<Uint8Array>) {
    size += part.byteLength;
    if (size > max) {
      await res.body.cancel().catch(() => {});
      throw new Error(`pack larger than ${max} bytes`);
    }
    parts.push(part);
  }
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const p of parts) (bytes.set(p, at), (at += p.byteLength));
  return bytes;
}

export type Hashed = { archive: { sha256: string; size: number }; files: { path: string; sha256: string; size: number }[]; entries: Record<string, Uint8Array>; nameProblems: NameProblem[] };

/** The limits the gateway applies when a pack is uploaded (gateway src/intake.ts PACK_LIMITS): no accepted pack goes past them. */
export const PACK_LIMITS = { entries: 10_000, unpackedBytes: 4 * 1024 ** 3, entryBytes: 2 * 1024 ** 3, ratio: 200, ratioFloor: 1024 * 1024 };

/**
 * fflate gives every entry a buffer of its declared size before inflating into it (a smaller real size is only cut short), so
 * judging the declared sizes before each entry is opened keeps a zip bomb from taking the runner's memory.
 */
export function hashPack(bytes: Uint8Array, limits = PACK_LIMITS): Hashed {
  let count = 0, total = 0;
  const names = new Set<string>();
  const entries = unzipSync(bytes, {
    filter: (f) => {
      if (++count > limits.entries) throw new Error(`the pack has more than ${limits.entries} entries`);
      // Two entries of one name would leave only the last one here, while other unzippers may keep the first; "__proto__"
      // would vanish from the file list altogether. A link is refused, as the launcher refuses it.
      if (names.has(f.name)) throw new Error(`${f.name} is in the pack twice`);
      names.add(f.name);
      if (f.name.split("/").includes("__proto__")) throw new Error(`${f.name} is not an allowed name`);
      if (((f.attrs >>> 16) & 0o170000) === 0o120000) throw new Error(`${f.name} is a link`);
      total += f.originalSize;
      if (f.originalSize > limits.entryBytes) throw new Error(`${f.name} is larger than ${limits.entryBytes} bytes when unpacked`);
      if (total > limits.unpackedBytes) throw new Error(`the pack is larger than ${limits.unpackedBytes} bytes when unpacked`);
      if (f.originalSize > limits.ratioFloor && f.originalSize / Math.max(f.size, 1) > limits.ratio) throw new Error(`${f.name} is compressed too far (a zip bomb?)`);
      return !f.name.endsWith("/");
    },
  });
  const files = Object.entries(entries)
    .map(([path, b]) => ({ path, sha256: sha256(b), size: b.byteLength }))
    .sort(byPath);
  return { archive: { sha256: sha256(bytes), size: bytes.byteLength }, files, entries, nameProblems: nameProblems(bytes) };
}
