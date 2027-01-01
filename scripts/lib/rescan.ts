type Published = { index: { mods: { ident: string; revoked: unknown; releases: { rev: string; revoked: unknown; archive: { sha256: string; at: string } }[] }[] } };

/**
 * Revoked releases are already switched off on every machine. Withdrawn ones are scanned too: copies already installed
 * keep working.
 */
export function releasesToScan(envelope: Published) {
  return envelope.index.mods.flatMap((m) => (m.revoked ? [] : m.releases.filter((r) => !r.revoked).map((r) => ({ ident: m.ident, rev: r.rev, sha256: r.archive.sha256, at: r.archive.at }))));
}

/**
 * The order of a day's scan. Once one run can't reach every release, each day has to go on where the others were not: a start that
 * moves by one release a day would leave some unscanned for years. Steps of the golden ratio spread the starts evenly, whatever
 * the number of releases and however many of them a run gets through, and need nothing written down from one day to the next.
 */
export function scanOrder<T>(all: T[], day: number): T[] {
  const start = Math.floor(((day * 0.6180339887498949) % 1) * all.length);
  return [...all.slice(start), ...all.slice(0, start)];
}
