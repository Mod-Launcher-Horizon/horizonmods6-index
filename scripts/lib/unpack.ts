// What the scanners read is written from the same reading of the zip that is hashed and checked. Another unzip program may
// take an entry's size or method from another place in the file, and then scan something else than players get.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve, sep } from "node:path";
import { hashPack } from "./archive.js";

export function unpack(bytes: Uint8Array, dir: string): void {
  const root = resolve(dir);
  mkdirSync(root, { recursive: true });
  for (const [name, content] of Object.entries(hashPack(bytes).entries)) {
    const to = resolve(root, name);
    if (!to.startsWith(root + sep)) throw new Error(`${name} points outside the pack`);
    mkdirSync(dirname(to), { recursive: true });
    // never over a file already written: two names must not become one on the way
    writeFileSync(to, content, { flag: "wx" });
  }
}
