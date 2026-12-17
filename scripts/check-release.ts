// check-release.yml, step 1: download the pinned pack, check its hash, unzip, hash every file, run the checks.
// Writes report.json and attest.json (files whose GitHub attestation the next step verifies). Needs no secrets.
import { writeFileSync } from "node:fs";
import { download, hashPack } from "./lib/archive.js";
import { runChecks } from "./lib/checks.js";

const env = (k: string) => {
  const v = process.env[k];
  if (!v) throw new Error(`${k} is not set`);
  return v;
};
const at = `${env("SOURCE")}:${env("REPO")}@${env("COMMIT")}:${env("PACK_PATH")}`;
const bytes = await download(at);
const pack = hashPack(bytes);
const result = pack.archive.sha256 === env("SHA256")
  ? runChecks(pack, { ident: env("IDENT"), rev: env("REV") })
  : { errors: [{ code: "archive_hash", message: "the pack at the pinned commit is not the one the gateway saw" }], flags: [], attest: [] };
writeFileSync("report.json", JSON.stringify({ at, archive: pack.archive, files: pack.files, errors: result.errors, flags: result.flags }, null, 1));
writeFileSync("attest.json", JSON.stringify(result.attest));
writeFileSync("pack.hzpack", bytes);
console.log(`${at}: ${result.errors.length} errors, ${result.flags.length} flags, ${result.attest.length} attestations to verify`);
