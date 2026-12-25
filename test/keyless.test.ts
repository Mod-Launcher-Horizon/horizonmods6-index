// Keyless envelopes: verified against Sigstore's trusted root (fetched through TUF), bound to the exact bytes, and to
// the pinned signer. The bundle here is real Sigstore test data (see test/data/NOTICE.md): signed by a person, not by
// our workflow, over test/data/person.txt.
import { readFileSync } from "node:fs";
import { verify } from "sigstore";
import { describe, expect, it } from "vitest";
import { type Envelope, PRODUCTION_PINS, canonicalJson, verifyEnvelope } from "../scripts/lib/canon.js";

const bundle = JSON.parse(readFileSync(new URL("./data/person.sigstore.json", import.meta.url), "utf8"));
const file = readFileSync(new URL("./data/person.txt", import.meta.url));

describe("keyless signatures", () => {
  it("verify the exact bytes only", async () => {
    await expect(verify(bundle, file)).resolves.toBeDefined();
    const changed = Buffer.from(file);
    changed[0] = changed[0]! ^ 1;
    await expect(verify(bundle, changed)).rejects.toThrow();
  }, 30000);

  it("are refused when the signer is not the pinned workflow, or the bytes are not the index", async () => {
    const index = { kind: "horizon.index", schema: 1, seq: 1, issuedAt: "x", expiresAt: "y", source: { repo: "r", run: "1" }, mods: [] } as Envelope["index"];
    expect(canonicalJson(index)).not.toBe(file.toString());
    expect(await verifyEnvelope({ index, bundle })).toBe(false);
  }, 30000);

  it("pin the production signer as the launcher does: owner and repository ids, a GitHub-hosted runner, a manual or scheduled run", async () => {
    const published = JSON.parse(readFileSync(new URL("./data/published-index.json", import.meta.url), "utf8")) as Envelope;
    expect(await verifyEnvelope(published)).toBe(true);
    const prod = "https://github.com/Mod-Launcher-Horizon/horizonmods6-index/.github/workflows/sign-index.yml@refs/heads/main";
    expect(await verifyEnvelope(published, {}, prod, { ...PRODUCTION_PINS, ownerId: "1" })).toBe(false);
    expect(await verifyEnvelope(published, {}, prod, { ...PRODUCTION_PINS, repoId: "1" })).toBe(false);
    expect(await verifyEnvelope(published, {}, prod, { ...PRODUCTION_PINS, triggers: ["push"] })).toBe(false);
  }, 60_000);
});
