// The gateway takes a check report of at most 64 KiB with at most 200 errors and 200 flags (routes/internal.ts). A bigger one
// would be refused, and the creator would see no result at all, so it is cut to what fits: files first, then findings.
type Report = { errors: unknown[]; flags: unknown[]; files?: unknown[] } & Record<string, unknown>;

const MAX_BYTES = 60 * 1024; // room for what goes around the report
const MAX_LIST = 200, MAX_FILES = 300;

const cut = (list: unknown[], most: number) =>
  list.length <= most ? list : [...list.slice(0, most - 1), { code: "more", message: `and ${list.length - most + 1} more` }];

export function fitReport<T extends Report>(report: T): T {
  let files = MAX_FILES, most = MAX_LIST;
  for (;;) {
    const r = { ...report, errors: cut(report.errors, most), flags: cut(report.flags, most), ...(report.files ? { files: report.files.slice(0, files) } : {}) };
    // With one entry left in each list there is nothing more to cut.
    if (Buffer.byteLength(JSON.stringify(r)) <= MAX_BYTES || most === 1) return r;
    if (files > 0) files = Math.floor(files / 2);
    else most = Math.max(1, Math.floor(most / 2));
  }
}
