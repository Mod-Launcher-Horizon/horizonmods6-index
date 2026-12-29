import type { Finding } from "./checks.js";

/** yara.sh's lines as notes. `root` is the folder that was scanned, taken off the file names. */
export function yaraMatches(out: string, root = "scan"): { rule: string; path: string }[] {
  const per = new Map<string, number>();
  return out.split("\n").flatMap((line) => {
    const m = /^([A-Za-z_][A-Za-z0-9_]*) (.+)$/.exec(line);
    if (!m) return [];
    // a few files per rule, so one noisy rule never hides another
    const n = (per.get(m[1]!) ?? 0) + 1;
    per.set(m[1]!, n);
    return n <= 10 ? [{ rule: m[1]!, path: m[2]!.startsWith(`${root}/`) ? m[2]!.slice(root.length + 1) : m[2]! }] : [];
  });
}

export const yaraFindings = (out: string): Finding[] =>
  yaraMatches(out).map(({ rule, path }) => ({ code: `yara_${rule.toLowerCase()}`, message: `matches the rule ${rule.replaceAll("_", " ")}`, path }));
