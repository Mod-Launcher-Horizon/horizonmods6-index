// check-release.yml, step 1: download the pinned pack, check its hash, unzip, hash every file, run the checks.
// Writes report.json and attest.json (files whose GitHub attestation the next step verifies). Needs no secrets.
import { writeFileSync } from "node:fs";
import { download, hashPack, type Hashed } from "./lib/archive.js";
import { isProgram, runChecks, sha256 } from "./lib/checks.js";
import { readProgram } from "./lib/programs.js";

const env = (k: string) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is not set`);
  return v;
};
const at = `${env("SOURCE")}:${env("REPO")}@${env("COMMIT")}:${env("PACK_PATH")}`;
const bytes = await download(at);
let pack: Hashed;
try {
  pack = hashPack(bytes);
} catch (e) {
  // Past the upload limits (a zip bomb, too many files): it fails here and is never unpacked by the steps after this one.
  const errors = [{ code: "archive", message: `the pack cannot be opened within the upload limits: ${(e as Error).message}` }];
  writeFileSync("report.json", JSON.stringify({ at, archive: { sha256: sha256(bytes), size: bytes.byteLength }, files: [], errors, flags: [] }, null, 1));
  writeFileSync("attest.json", "[]");
  console.log(`${at}: refused, ${errors[0]!.message}`);
  process.exit(0);
}
const result = pack.archive.sha256 === env("SHA256")
  ? runChecks(pack, { ident: env("IDENT"), rev: env("REV") })
  : { errors: [{ code: "archive_hash", message: "the pack at the pinned commit is not the one the gateway saw" }], flags: [], attest: [] };
// What each program asks the system for, as notes for the reviewer.
let network = false;
try {
  network = JSON.parse(new TextDecoder().decode(pack.entries["pack.json"])).features?.network === true;
} catch {
  // a bad pack.json is already an error above
}
for (const f of pack.files) {
  const b = pack.entries[f.path];
  if (!b || !isProgram(b)) continue;
  if (result.flags.length >= 150) {
    result.flags.push({ code: "static_unreadable", message: "too many notes: the remaining programs were not looked at", path: f.path });
    break;
  }
  result.flags.push(...readProgram(f.path, b, network));
}
writeFileSync("report.json", JSON.stringify({ at, archive: pack.archive, files: pack.files, errors: result.errors, flags: result.flags }, null, 1));
writeFileSync("attest.json", JSON.stringify(result.attest));
writeFileSync("pack.hzpack", bytes);
console.log(`${at}: ${result.errors.length} errors, ${result.flags.length} flags, ${result.attest.length} attestations to verify`);
