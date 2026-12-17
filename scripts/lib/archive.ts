// Downloads a pinned pack and hashes it: the whole archive, and every entry (sorted by path).
import { unzipSync } from "fflate";
import { createHash } from "node:crypto";

export const MAX_PACK = 100 * 1024 * 1024;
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

export async function download(at: string, max = MAX_PACK): Promise<Uint8Array> {
  const res = await fetch(rawUrl(at));
  if (!res.ok) throw new Error(`download failed (${res.status}) for ${at}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  if (bytes.byteLength > max) throw new Error(`pack larger than ${max} bytes`);
  return bytes;
}

export type Hashed = { archive: { sha256: string; size: number }; files: { path: string; sha256: string; size: number }[]; entries: Record<string, Uint8Array> };

export function hashPack(bytes: Uint8Array): Hashed {
  const entries = unzipSync(bytes, { filter: (f) => !f.name.endsWith("/") });
  const files = Object.entries(entries)
    .map(([path, b]) => ({ path, sha256: sha256(b), size: b.byteLength }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { archive: { sha256: sha256(bytes), size: bytes.byteLength }, files, entries };
}
