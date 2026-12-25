// The launcher's golden vector (horizonmods6-app hz-index/tests/golden-index.json, signed with the public dev seed 0x49 × 32)
// must verify here too, and signing its payload with the same seed must give the same signature: TypeScript and Rust
// canonicalise identically.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type Envelope, canonicalJson, signCanonical, verifyEnvelope } from "../scripts/lib/canon.js";

const golden = JSON.parse(readFileSync(new URL("./golden-index.json", import.meta.url), "utf8")) as Extract<Envelope, { keyId: string }>;
const devKeys = JSON.parse(readFileSync(new URL("./dev-keys.json", import.meta.url), "utf8")) as Record<string, string>;
// PKCS#8 for an ed25519 seed: fixed prefix + the 32-byte seed.
const devPkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 0x49)]).toString("base64");

describe("golden vector", () => {
  it("verifies with the dev key", async () => {
    expect(await verifyEnvelope(golden, devKeys)).toBe(true);
  });
  it("is reproduced byte for byte by the TypeScript signer", async () => {
    expect(await signCanonical(golden.index, devPkcs8)).toBe(golden.signature);
  });
  it("fails when anything changes, or with another key table", async () => {
    const tampered = structuredClone(golden);
    tampered.index.mods[0]!.releases[0]!.archive.sha256 = "0".repeat(64);
    expect(await verifyEnvelope(tampered, devKeys)).toBe(false);
    expect(await verifyEnvelope(golden, {})).toBe(false);
    expect(() => canonicalJson({ a: 1.5 })).toThrow();
  });

  it("refuses what the launcher would read differently: a lone surrogate, a field name that is not plain ASCII", () => {
    expect(() => canonicalJson({ a: "x\ud800y" })).toThrow(/lone surrogate/);
    expect(() => canonicalJson({ "é": 1 })).toThrow(/plain ASCII/);
    expect(canonicalJson({ b: "😀 ok", a: [1] })).toBe('{"a":[1],"b":"😀 ok"}');
  });
});
