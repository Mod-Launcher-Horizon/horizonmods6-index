// The work of the hash job (hash-releases.ts): downloads new releases and gets the sha256 of each of their files.
import { execFileSync } from "node:child_process";
import { createHash, randomInt } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_PACK, PACK_LIMITS, download } from "./archive.js";
import type { Hashes, StateRelease } from "./build.js";
import type { FileHash } from "./canon.js";
import { byPath } from "./shape.js";

const HASH_MS = 60_000;
/** On Windows "python3" is only a pointer to the Store. The signing workflow runs on Linux; this is for running the tests at home. */
const PYTHON = process.platform === "win32" ? "python" : "python3";
const SCRIPT = fileURLToPath(new URL("../hash-zip.py", import.meta.url));

/** The files of a pack as Python's zip reader sees them. */
export function hashZip(file: string, limits = PACK_LIMITS): FileHash[] {
  const args = ["-I", SCRIPT, file, ...[limits.entries, limits.unpackedBytes, limits.entryBytes].map(String)];
  try {
    const out = execFileSync(PYTHON, args, { encoding: "utf8", timeout: HASH_MS, maxBuffer: 64 * 1024 * 1024, stdio: "pipe" });
    return (JSON.parse(out) as FileHash[]).sort(byPath);
  } catch (e) {
    const { code, stderr } = e as { code?: string; stderr?: string };
    if (code === "ETIMEDOUT") throw new Error(`hashing its files took over ${HASH_MS / 1000} seconds`);
    throw new Error(stderr?.trim() || "its files could not be hashed"); // the script's own words
  }
}

/**
 * The hashes of these releases, and why any is missing. Starts at another release every run: a few hosts that never answer use
 * up the time, and must not do so before the same releases always.
 */
export async function hashReleases(todo: { key: string; release: StateRelease }[], until: AbortSignal, first = randomInt(Math.max(todo.length, 1))): Promise<{ hashes: Hashes; missed: { key: string; why: string }[] }> {
  const hashes: Hashes = {}, missed: { key: string; why: string }[] = [];
  const dir = mkdtempSync(join(tmpdir(), "hash-")), file = join(dir, "pack");
  try {
    for (const { key, release } of [...todo.slice(first), ...todo.slice(0, first)]) {
      try {
        const bytes = await download(release.archive.at, MAX_PACK, until);
        writeFileSync(file, bytes);
        hashes[key] = { archive: createHash("sha256").update(bytes).digest("hex"), files: hashZip(file) };
      } catch (e) {
        missed.push({ key, why: (e as Error).message });
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
  return { hashes, missed };
}
