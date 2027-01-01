// Sigstore's public root comes over the network. While it can't be had, nothing is known about a signature. No connection is made here.
import { afterEach, describe, expect, it, vi } from "vitest";
import { type Envelope, verifyEnvelope } from "../scripts/lib/canon.js";

let down = 0, asked = 0, genuine = true;
vi.mock("sigstore", () => {
  const createVerifier = async () => {
    asked++;
    if (down-- > 0) throw new Error("error refreshing TUF metadata");
    return { verify: () => { if (!genuine) throw new Error("signature verification failed"); } };
  };
  // as sigstore-js writes it: the root first, then the signature
  return { createVerifier, verify: async (bundle: unknown, data: unknown) => ((await createVerifier()).verify as (...a: unknown[]) => void)(bundle, data) };
});
const signed = { index: { kind: "horizon.index", schema: 1, seq: 1, issuedAt: "x", expiresAt: "y", source: { repo: "r", run: "1" }, mods: [] }, bundle: {} } as Envelope;

async function verified(failing: number) {
  [down, asked] = [failing, 0];
  vi.useFakeTimers();
  vi.spyOn(console, "log").mockImplementation(() => {});
  const answer = verifyEnvelope(signed).catch((e: Error) => e.message);
  await vi.runAllTimersAsync();
  return answer;
}
afterEach(() => { genuine = true; vi.useRealTimers(); vi.restoreAllMocks(); });

describe("a Sigstore that does not answer", () => {
  it("for a moment is asked again", async () => {
    expect(await verified(3)).toBe(true);
  });

  it("is never taken for a signature that does not verify", async () => {
    expect(await verified(Infinity)).toMatch(/no signature was checked.*error refreshing TUF metadata/);
    expect(asked).toBe(4);
    genuine = false;
    expect(await verified(0)).toBe(false);
  });
});
