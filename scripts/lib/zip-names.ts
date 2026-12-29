// The names in a pack, read from the zip itself: what fflate gives leaves out folders, and does not tell when another reader
// would see another name. A pack refused here is one the launcher would not install, or not as it was reviewed.
export type NameProblem = { code: string; message: string; path?: string };

const END = 0x06054b50, ENTRY = 0x02014b50, LOCAL = 0x04034b50, UTF8 = 0x800;
/** Info-ZIP's extra field with a second name, which unzip and the launcher's reader take instead of the first. */
const UNICODE_PATH = 0x7075;
/** Far beyond any real pack (Windows itself stops at 260 letters by default), and it keeps the work on the folders of a pack small. */
const MAX_NAME = 1024, MAX_FOLDERS = 64;
const MAX_SHOWN = 20;

/** The launcher's rule for every part of a path (SafePath in hz-apply): no "." or "..", and a name Windows can store that is no device. */
export function launcherTakes(path: string): boolean {
  return path.replace(/\/$/, "").split("/").every((s) =>
    s !== "" && !/[. ]$/.test(s) && !/[\p{Cc}\\:<>"|?*]/u.test(s) && !/^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9\u00b9\u00b2\u00b3])$/i.test(s.split(".")[0]!.trimEnd()));
}

/** Every problem with the names, at most MAX_SHOWN of them, so that a creator can fix a pack in one go. Empty: none. */
export function nameProblems(b: Uint8Array): NameProblem[] {
  const layout = [{ code: "zip_layout", message: "the zip is not laid out in the ordinary way, so programs may read it differently (something before, inside or after it, a damaged list of files, or the zip64 form, which a pack within the size limits does not need): pack it again with another zip program" }];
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
  if (end < 0 || end + 22 + v.getUint16(end + 20, true) !== b.length) return layout; // the zip's comment, and nothing after it
  const size = v.getUint32(end + 12, true), start = v.getUint32(end + 16, true);
  if (start + size !== end) return layout;

  const found: NameProblem[] = [];
  const add = (code: string, message: string, path: string) => void found.push({ code, message, path });
  const files = new Set<string>(), all = new Map<string, string>(); // lowercase, as Windows compares them; `all` leads to the real spelling
  let at = start, count = 0;
  for (let next = at; at < end; at = next, count++) {
    if (at + 46 > end || v.getUint32(at, true) !== ENTRY) return layout;
    const nameEnd = at + 46 + v.getUint16(at + 28, true), extraEnd = nameEnd + v.getUint16(at + 30, true);
    next = extraEnd + v.getUint16(at + 32, true);
    if (next > end) return layout;
    const raw = b.subarray(at + 46, nameEnd), local = v.getUint32(at + 42, true);
    if (local + 30 > start || v.getUint32(local, true) !== LOCAL) return layout;
    const localEnd = local + 30 + v.getUint16(local + 26, true), localExtraEnd = localEnd + v.getUint16(local + 28, true);
    if (localExtraEnd > start) return layout;

    // Before anything reads the name: the folders of a few very deep paths are far more to go through than the zip itself.
    if (raw.length > MAX_NAME || raw.reduce((n, c) => n + (c === 0x2f ? 1 : 0), 0) > MAX_FOLDERS) {
      add("long_name", `a file name in the zip is longer than ${MAX_NAME} bytes or more than ${MAX_FOLDERS} folders deep (only its beginning is shown)`, `${new TextDecoder().decode(raw.subarray(0, 80))}…`);
      continue;
    }
    const name = new TextDecoder("utf-8", { ignoreBOM: true }).decode(raw); // "\ufffd" for what is not UTF-8: still enough to find the file
    if ((!(v.getUint16(at + 8, true) & UTF8) && raw.some((c) => c > 0x7f)) || !same(new TextEncoder().encode(name), raw)) {
      add("names_not_utf8", "this name has accents or other special letters that are not marked as UTF-8, and programs read those differently: pack it again with another zip program, or use plain names", name);
      continue;
    }
    if ((v.getUint16(at + 8, true) | v.getUint16(local + 6, true)) & 1) add("encrypted", "this file is locked with a password, so nobody can check it: pack it again without one", name);
    // The method, check sum and sizes stand twice too. With bit 3 the first copy may be left at zero, never say something else.
    const later = v.getUint16(local + 6, true) & 8;
    const told = (l: number, c: number) => { const x = v.getUint32(local + l, true); return x === v.getUint32(at + c, true) || (!!later && x === 0); };
    if (v.getUint16(local + 8, true) !== v.getUint16(at + 10, true) || !told(14, 16) || !told(18, 20) || !told(22, 24)) {
      add("two_contents", "the zip says two different things about what is in this file, so programs may unpack it differently: pack it again with another zip program", name);
    }
    if (!same(b.subarray(local + 30, localEnd), raw) || otherName(nameEnd, extraEnd, raw) || otherName(localEnd, localExtraEnd, raw)) {
      add("hidden_name", "the zip gives this file a second, different name: pack it again with another zip program", name);
    }
    if (!launcherTakes(name)) add("unsafe_path", "not a file name the launcher can install (Windows must be able to store it)", name);
    const path = name.replace(/\/$/, "").toLowerCase();
    if (all.has(path)) add("same_name", "Windows takes this for the same name as another one in the pack", name);
    else all.set(path, name);
    if (!name.endsWith("/")) files.add(path);
  }
  if (count !== v.getUint16(end + 10, true)) return layout;
  // Looked up one by one, never kept: all folders of all files can be far larger than the zip.
  for (const [path, name] of all) for (let i = path.indexOf("/"); i >= 0; i = path.indexOf("/", i + 1)) {
    if (!files.has(path.slice(0, i))) continue;
    add("same_name", "a folder of this file has the same name as another file in the pack", name);
    break;
  }
  if (found.length <= MAX_SHOWN) return found;
  return [...found.slice(0, MAX_SHOWN), { code: "more_names", message: `and ${found.length - MAX_SHOWN} more problems with names` }];
}
