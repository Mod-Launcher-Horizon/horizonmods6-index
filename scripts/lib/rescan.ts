type Published = { index: { mods: { ident: string; revoked: unknown; releases: { rev: string; revoked: unknown; archive: { sha256: string; at: string } }[] }[] } };

/**
 * Revoked releases are already switched off on every machine. Withdrawn ones are scanned too: copies already installed
 * keep working.
 */
export function releasesToScan(envelope: Published) {
  return envelope.index.mods.flatMap((m) => (m.revoked ? [] : m.releases.filter((r) => !r.revoked).map((r) => ({ ident: m.ident, rev: r.rev, sha256: r.archive.sha256, at: r.archive.at }))));
}
