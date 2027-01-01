import { execFileSync, spawnSync } from "node:child_process";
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

  it("never read a failed YARA scan as nothing found", () => {
    const dir = mkdtempSync(join(tmpdir(), "yara-"));
    const run = (script: string) => {
      writeFileSync(join(dir, "yara"), `#!/bin/sh\n${script}\n`);
      chmodSync(join(dir, "yara"), 0o755);
      return spawnSync("bash", ["scripts/yara.sh", "scripts/lib"], { env: { ...process.env, PATH: dir + delimiter + process.env.PATH } }).status;
    };
    expect(run("exit 0")).toBe(0);
    expect(run("echo 'error: rules.yar(1): syntax error' >&2; exit 1")).not.toBe(0);
    expect(run("exit 1")).not.toBe(0);
    expect(run("echo 'error scanning x: could not open file' >&2; exit 0")).not.toBe(0);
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

  it("ask Sigstore again for the signature, which is the last thing a run needs from others", () => {
    expect(readFileSync("scripts/sign-index.ts", "utf8")).toContain("await askAgain(() => sign(");
  });

  it("limit all downloads of a job together", () => {
    for (const f of ["hash-releases.ts", "build-index.ts"]) expect(readFileSync(`scripts/${f}`, "utf8"), f).toContain("AbortSignal.timeout(DOWNLOADS_MS)");
    expect(DOWNLOADS_MS).toBe(5 * 60_000);
  });
});

/** Keys written twice in one mapping: GitHub refuses the whole workflow, and nothing here would say so. */
function duplicateKeys(yaml: string): string[] {
  const open: { indent: number; keys: Set<string> }[] = [], twice: string[] = [];
  let block = -1; // the indent of the key that started a "|" block, whose lines are text
  for (const [n, line] of yaml.split("\n").entries()) {
    if (!line.trim() || line.trim().startsWith("#")) continue;
    let indent = line.length - line.trimStart().length;
    if (block >= 0 && indent > block) continue;
    block = -1;
    let text = line.trimStart();
    const item = text.startsWith("- ");
    if (item) (indent += 2), (text = text.slice(2));
    while (open.length && (open.at(-1)!.indent > indent || (item && open.at(-1)!.indent === indent))) open.pop();
    const key = /^([A-Za-z_][\w-]*):(\s|$)/.exec(text)?.[1];
    if (!key) continue;
    if (open.at(-1)?.indent !== indent) open.push({ indent, keys: new Set() });
    if (open.at(-1)!.keys.has(key)) twice.push(`line ${n + 1}: ${key}`);
    open.at(-1)!.keys.add(key);
    if (/:\s*[|>][-+]?\s*$/.test(text)) block = indent;
  }
  return twice;
}

describe("the workflow files", () => {
  it("name no key twice", () => {
    expect(duplicateKeys("a:\n  b: 1\n  b: 2\n")).toEqual(["line 3: b"]);
    for (const f of ["sign-index.yml", "check-release.yml", "rescan.yml", "ci.yml"]) expect(duplicateKeys(readFileSync(`.github/workflows/${f}`, "utf8")), f).toEqual([]);
  });
  it("tie an attestation to the pack's own source commit, on GitHub's runners", () => {
    expect(readFileSync(".github/workflows/check-release.yml", "utf8")).toContain('--signer-workflow "$repo/$workflow" --source-digest "$commit" --deny-self-hosted-runners');
  });
});
