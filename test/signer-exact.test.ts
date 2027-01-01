// Who signed is compared with sigstore-js's own code, which takes the expected name for a regular expression. The signature is the real
// one of test/data/published-index.json, and the root is the copy the library carries: no connection is made here.
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { type Envelope, PRODUCTION_PINS, SIGNER, exactly, verifyEnvelope } from "../scripts/lib/canon.js";

const { createVerificationPolicy, toTrustMaterial, TrustedRoot, Verifier, toSignedEntity, bundleFromJSON, verifySubjectAlternativeName, root } = vi.hoisted(() => {
  // what sigstore-js itself is made of
  const sigstore = process.getBuiltinModule("node:module").createRequire(import.meta.url).resolve("sigstore");
  const inside = process.getBuiltinModule("node:module").createRequire(sigstore);
  return {
    ...inside("./config.js"), ...inside("@sigstore/verify"), ...inside("@sigstore/bundle"), ...inside("@sigstore/protobuf-specs"),
    ...inside(inside.resolve("@sigstore/verify").replace(/index\.js$/, "policy.js")),
    root: Object.values(inside(inside.resolve("@sigstore/tuf").replace(/dist[\\/]index\.js$/, "seeds.json")) as Record<string, { targets: Record<string, string> }>)[0]!.targets["trusted_root.json"]!,
  };
});
vi.mock("sigstore", () => ({
  // createVerifier of sigstore-js, without fetching the root
  createVerifier: async (options: object) => {
    const verifier = new Verifier(toTrustMaterial(TrustedRoot.fromJSON(JSON.parse(Buffer.from(root, "base64").toString("utf8")))), {});
    const policy = createVerificationPolicy(options);
    return { verify: (bundle: unknown, data: Buffer) => verifier.verify(toSignedEntity(bundleFromJSON(bundle), data), policy) };
  },
}));
const published = JSON.parse(readFileSync(new URL("./data/published-index.json", import.meta.url), "utf8")) as Envelope;

describe("the signer of the index", () => {
  it("is the whole name, as in the launcher, not one that begins or ends with it", async () => {
    expect(await verifyEnvelope(published, {}, SIGNER, PRODUCTION_PINS)).toBe(true);
    for (const part of [SIGNER.slice(0, -1), SIGNER.slice("https://".length), "sign-index", SIGNER.replace("sign-index.yml", "sign.index.yml")]) {
      expect(await verifyEnvelope(published, {}, part, PRODUCTION_PINS), part).toBe(false);
    }
  });

  it("is not the same workflow on another branch", () => {
    const fits = (name: string) => { try { verifySubjectAlternativeName(exactly(SIGNER), name); return true; } catch { return false; } };
    expect(fits(SIGNER)).toBe(true);
    for (const other of [`${SIGNER}-test`, `${SIGNER}/x`, `${SIGNER}\n`, `https://evil.test/?${SIGNER}`, SIGNER.replace("sign-index.yml", "sign-indexxyml")]) expect(fits(other), other).toBe(false);
  });
});
