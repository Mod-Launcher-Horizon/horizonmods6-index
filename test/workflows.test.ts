import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "vitest";
import { DOWNLOADS_MS } from "../scripts/lib/archive.js";

const signIndex = readFileSync(".github/workflows/sign-index.yml", "utf8");
/** The text of one job of sign-index.yml. */
const job = (name: string) => signIndex.split(/\n  (?=[a-z]+:\n)/).find((j) => j.startsWith(`${name}:\n`))!;

describe("the workflows", () => {
  it("call a pack clean only when ClamAV read all of it", () => {
    const dir = mkdtempSync(join(tmpdir(), "clam-"));
    const scan = (code: number, ...lines: string[]) => {
      writeFileSync(join(dir, "clamscan"), `#!/bin/sh\ncat <<'END'\n${lines.join("\n")}\nEND\nexit ${code}\n`);
      chmodSync(join(dir, "clamscan"), 0o755);
      return execFileSync("bash", ["scripts/clamav.sh", "scan"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], env: { ...process.env, PATH: dir + delimiter + process.env.PATH } }).trim();
    };
    const limit = "scan/big.dll: Heuristics.Limits.Exceeded.MaxFileSize FOUND", virus = "scan/a.dll: Win.Test.EICAR_HDB-1 FOUND";
    expect(scan(0)).toBe("clean");
    expect(scan(1, virus)).toBe("found");
    expect(scan(1, limit)).toBe("error");
    expect(scan(1, "scan/a.zip: Heuristics.Encrypted.Zip FOUND")).toBe("error");
    expect(scan(1, limit, virus)).toBe("found");
    expect(scan(1, "scan/Heuristics.Limits.Exceeded FOUND: Win.Test.EICAR_HDB-1 FOUND")).toBe("found");
    expect(scan(2)).toBe("error");
  });

  it("unpack every artifact into a folder of its own, never over the checkout", () => {
    for (const f of ["sign-index.yml", "check-release.yml", "rescan.yml"]) {
      const uses = [...readFileSync(`.github/workflows/${f}`, "utf8").matchAll(/download-artifact@[^\n]*\n(?:\s+continue-on-error:[^\n]*\n)?\s+with: ([^\n]*)/g)];
      expect(uses.length, f).toBeGreaterThan(0);
      for (const [, w] of uses) expect(w, f).toMatch(/path: (in|signed)(\/[a-z]+)? /);
    }
  });

  it("handle packs only in jobs without a token, and take the hash list's digest from a job output", () => {
    for (const [name, script] of [["hash", "hash-releases.ts"], ["build", "build-index.ts"]] as const) {
      expect(job(name)).toContain(script);
      expect(job(name)).toContain("permissions: { contents: read }");
    }
    // Any job can replace an artifact, so the artifact alone proves nothing about who wrote it.
    expect(job("sign")).toContain("HASHES_SHA256: ${{ needs.hash.outputs.sha256 }}");
    expect(job("sign")).toMatch(/needs: \[hash, build\]/);
  });

  it("pass on only files the job that made them vouches for", () => {
    for (const name of ["hash", "build", "sign"]) expect(job(name), name).toMatch(/outputs: \{ sha256: "\$\{\{ steps\.sum\.outputs\.sha256 }}" }[\s\S]*id: sum\n\s+run: echo "sha256=/);
    expect(job("sign")).toContain("PAYLOAD_SHA256: ${{ needs.build.outputs.sha256 }}");
    for (const name of ["publish", "mirror"]) expect(job(name), name).toMatch(/needs: [^\n]*sign[\s\S]*needs\.sign\.outputs\.sha256[\s\S]*sha256sum --check --strict/);
  });

  it("give every job a time limit: runs go one at a time, so a job that hangs would hold up every revocation", () => {
    for (const f of ["sign-index.yml", "check-release.yml", "rescan.yml", "ci.yml"]) {
      const text = readFileSync(`.github/workflows/${f}`, "utf8");
      expect(text.match(/^    timeout-minutes: \d+$/gm)?.length, f).toBe(text.match(/^    runs-on: /gm)!.length);
    }
  });

  it("limit all downloads of a job together", () => {
    for (const f of ["hash-releases.ts", "build-index.ts"]) expect(readFileSync(`scripts/${f}`, "utf8"), f).toContain("AbortSignal.timeout(DOWNLOADS_MS)");
    expect(DOWNLOADS_MS).toBe(5 * 60_000);
  });
});
