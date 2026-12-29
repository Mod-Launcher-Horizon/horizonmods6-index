// unpack.ts <pack> <folder>: the files of a pack, for the scanners and the attestation check.
import { readFileSync } from "node:fs";
import { unpack } from "./lib/unpack.js";

const [pack, dir] = process.argv.slice(2);
if (!pack || !dir) throw new Error("usage: unpack.ts <pack> <folder>");
unpack(readFileSync(pack), dir);
