import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("the workflows", () => {
  it("unpack every artifact into a folder of its own, never over the checkout", () => {
    for (const f of ["sign-index.yml", "check-release.yml"]) {
      const uses = [...readFileSync(`.github/workflows/${f}`, "utf8").matchAll(/download-artifact@[^\n]*\n(?:\s+continue-on-error:[^\n]*\n)?\s+with: ([^\n]*)/g)];
      expect(uses.length, f).toBeGreaterThan(0);
      for (const [, w] of uses) expect(w, f).toMatch(/path: (in|signed) /);
    }
  });
});
