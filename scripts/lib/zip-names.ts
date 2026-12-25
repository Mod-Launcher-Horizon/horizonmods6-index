// The names in a pack, read from the zip itself: what fflate gives leaves out folders, and does not tell when another reader
// would see another name. A pack refused here is one the launcher would not install, or not as it was reviewed.
export type NameProblem = { code: string; message: string; path?: string };

const END = 0x06054b50, ENTRY = 0x02014b50, LOCAL = 0x04034b50, UTF8 = 0x800;
/** Info-ZIP's extra field with a second name, which unzip and the launcher's reader take instead of the first. */
const UNICODE_PATH = 0x7075;
/** Far beyond any real pack (Windows itself stops at 260 letters by default), and it keeps the work on the folders of a pack small. */
const MAX_NAME = 1024, MAX_FOLDERS = 64;

/** The launcher's rule for every part of a path (SafePath in hz-apply): no "." or "..", and a name Windows can store that is no device. */
export function launcherTakes(path: string): boolean {
  return path.replace(/\/$/, "").split("/").every((s) =>
    s !== "" && !/[. ]$/.test(s) && !/[\p{Cc}\\:<>"|?*]/u.test(s) && !/^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9\u00b9\u00b2\u00b3])$/i.test(s.split(".")[0]!.trimEnd()));
}

export function nameProblem(b: Uint8Array): NameProblem | null {
  const layout = { code: "zip_layout", message: "the zip is not laid out in the ordinary way, so programs may read it differently (something before or inside it, a damaged list of files, or the zip64 form, which a pack within the size limits does not need): pack it again with another zip program" };
  const hidden = (path: string) => ({ code: "hidden_name", message: "the zip gives this file a second, different name: pack it again with another zip program", path });
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const same = (x: Uint8Array, y: Uint8Array) => x.length === y.length && x.every((c, i) => c === y[i]);
  /** Whether the extra fields hold another name than this one. */
  const otherName = (from: number, to: number, name: Uint8Array) => {
    for (let at = from; at + 4 <= to; at += 4 + v.getUint16(at + 2, true)) {
      // the field: a version, the crc of the first name, the second name
      if (v.getUint16(at, true) === UNICODE_PATH && !same(b.subarray(at + 9, Math.min(at + 4 + v.getUint16(at + 2, true), to)), name)) return true;
    }
    return false;
  };
  let end = b.length - 22;
  while (end >= 0 && v.getUint32(end, true) !== END) end--;
  if (end < 0) return layout;
  const size = v.getUint32(end + 12, true), start = v.getUint32(end + 16, true);
  if (start + size !== end) return layout;

  const files = new Set<string>(), all = new Map<string, string>(); // lowercase, as Windows compares them; `all` leads to the real spelling
  let at = start, count = 0;
  for (; at < end; count++) {
    if (at + 46 > end || v.getUint32(at, true) !== ENTRY) return layout;
    const nameEnd = at + 46 + v.getUint16(at + 28, true), extraEnd = nameEnd + v.getUint16(at + 30, true), next = extraEnd + v.getUint16(at + 32, true);
    if (next > end) return layout;
    // Before anything reads the name: the folders of a few very deep paths are far more to go through than the zip itself.
    const slashes = nameEnd - at - 46 > MAX_NAME ? Infinity : b.subarray(at + 46, nameEnd).reduce((n, c) => n + (c === 0x2f ? 1 : 0), 0);
    // Only its beginning, and not strict: this is for the creator to find the file.
    if (slashes > MAX_FOLDERS) return { code: "long_name", message: `a file name in the zip is longer than ${MAX_NAME} bytes or more than ${MAX_FOLDERS} folders deep (only its beginning is shown)`, path: `${new TextDecoder().decode(b.subarray(at + 46, Math.min(nameEnd, at + 46 + 80)))}…` };
    const raw = b.subarray(at + 46, nameEnd), local = v.getUint32(at + 42, true);
    if (!(v.getUint16(at + 8, true) & UTF8) && raw.some((c) => c > 0x7f)) {
      return { code: "names_not_utf8", message: "the zip has file names with accents or other special letters that are not marked as UTF-8, and programs read those differently: pack it again with another zip program, or use plain names" };
    }
    if (local + 30 > start || v.getUint32(local, true) !== LOCAL) return layout;
    let name: string;
    try { name = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw); } catch { return layout; }
    if ((v.getUint16(at + 8, true) | v.getUint16(local + 6, true)) & 1) return { code: "encrypted", message: "a file in the zip is locked with a password, so nobody can check it: pack it again without one", path: name };
    const localEnd = local + 30 + v.getUint16(local + 26, true), localExtraEnd = localEnd + v.getUint16(local + 28, true);
    if (localExtraEnd > start) return layout;
    if (!same(b.subarray(local + 30, localEnd), raw) || otherName(nameEnd, extraEnd, raw) || otherName(localEnd, localExtraEnd, raw)) return hidden(name);
    if (!launcherTakes(name)) return { code: "unsafe_path", message: "not a file name the launcher can install (Windows must be able to store it)", path: name };
    const twice = { code: "same_name", message: "Windows takes this for the same name as another one in the pack", path: name };
    const path = name.replace(/\/$/, "").toLowerCase();
    if (all.has(path)) return twice;
    all.set(path, name);
    if (!name.endsWith("/")) files.add(path);
    at = next;
  }
  if (count !== v.getUint16(end + 10, true)) return layout;
  // Looked up one by one, never kept: all folders of all files can be far larger than the zip.
  for (const [path, name] of all) for (let i = path.indexOf("/"); i >= 0; i = path.indexOf("/", i + 1)) {
    if (files.has(path.slice(0, i))) return { code: "same_name", message: "a folder of this file has the same name as another file in the pack", path: name };
  }
  return null;
}
