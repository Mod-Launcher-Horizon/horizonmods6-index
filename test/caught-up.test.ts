import { expect, it, describe } from "vitest";
import type { IndexPayload } from "../scripts/lib/canon.js";
import { caughtUp, checkNotRolledBack } from "../scripts/lib/successor.js";

const index = (seq: number): IndexPayload => ({ kind: "horizon.index", schema: 1, seq, issuedAt: "2026-12-31T00:00:00Z", expiresAt: "2027-01-14T00:00:00Z", source: { repo: "o/i", run: "1" }, mods: [] });

describe("the index the gateway hands out", () => {
  const at = (seq: number) => ({ index: index(seq) });
  it("is asked for again while the one stored a moment ago is not handed out yet", async () => {
    const answers = [at(4), at(4), at(5)], waits: number[] = [];
    const held = await caughtUp(at(4), index(5), async () => answers.shift()!, async (ms) => waits.push(ms));
    expect(held.index.seq).toBe(5);
    expect([answers.length, waits.length]).toEqual([0, 3]);
    expect(() => checkNotRolledBack(held.index, index(5))).not.toThrow();
  });

  it("is refused when it stays an old one, and never waited for when it is not", async () => {
    let waited = 0;
    const wait = async (ms: number) => void (waited += ms);
    const old = await caughtUp(at(4), index(5), async () => at(4), wait);
    expect(() => checkNotRolledBack(old.index, index(5))).toThrow(/older index/);
    expect(waited).toBeGreaterThan(60_000); // as long as the gateway's store may need
    expect(waited).toBeLessThan(5 * 60_000); // the job has ten minutes
    waited = 0;
    for (const seq of [5, 6]) expect((await caughtUp(at(seq), index(5), () => Promise.reject(new Error("asked")), wait)).index.seq).toBe(seq);
    expect(waited).toBe(0);
  });
});
