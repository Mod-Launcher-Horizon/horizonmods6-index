// What a program says about itself by the functions it asks the system for, read without running it. These are notes for the
// reviewer, not verdicts: a mod that hooks a game does unusual things for good reasons, and a program can ask for functions
// while it runs, where nothing here sees it.
import type { Finding } from "./checks.js";

export type Imports = { libs: string[]; names: string[]; packed: boolean; /** A limit was reached: not everything was read. */ cut: boolean };

const MAX_LIBS = 500, MAX_NAMES = 100_000;
/** Entries looked at in one file, named or not: a table shared by many descriptors must not take minutes. */
const MAX_STEPS = 500_000;

const view = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, b.byteLength);
function cstr(b: Uint8Array, at: number, max = 256): string {
  if (at < 0 || at >= b.length) throw new Error("out of the file");
  let end = at;
  while (end < b.length && end - at < max && b[end] !== 0) end++;
  return new TextDecoder("latin1").decode(b.subarray(at, end));
}

/** Bits per byte: compressed or encrypted code is close to 8, ordinary code is around 6. */
function entropy(b: Uint8Array): number {
  const count = new Array<number>(256).fill(0);
  for (const x of b) count[x]!++;
  let e = 0;
  for (const n of count) if (n > 0) e -= (n / b.length) * Math.log2(n / b.length);
  return e;
}

/** Imports of a Windows program (PE). Throws on a file that is not shaped like one. */
export function peImports(b: Uint8Array): Imports {
  const d = view(b);
  const pe = d.getUint32(0x3c, true);
  if (d.getUint32(pe, true) !== 0x4550) throw new Error("no PE header");
  const sections = d.getUint16(pe + 6, true), optSize = d.getUint16(pe + 20, true), opt = pe + 24;
  const wide = d.getUint16(opt, true) === 0x20b;
  const dirs = opt + (wide ? 112 : 96), dirCount = d.getUint32(dirs - 4, true);
  const imageBase = wide ? Number(d.getBigUint64(opt + 24, true)) : d.getUint32(opt + 28, true);
  let packed = false, cut = sections > 96, steps = 0;
  const seen = new Set<string>();
  const measured = new Set<string>();
  const map: { va: number; size: number; raw: number; rawSize: number }[] = [];
  for (let i = 0; i < Math.min(sections, 96); i++) {
    const s = opt + optSize + i * 40;
    const name = cstr(b, s, 8), size = d.getUint32(s + 8, true), va = d.getUint32(s + 12, true), rawSize = d.getUint32(s + 16, true);
    // Windows reads a section from a multiple of 512, whatever the header says: read where it reads.
    const raw = d.getUint32(s + 20, true) & ~0x1ff;
    map.push({ va, size: Math.max(size, rawSize), raw, rawSize });
    const runs = (d.getUint32(s + 36, true) & 0x20000000) !== 0;
    if (/^(UPX|\.aspack|\.themida|\.vmp|\.enigma|MPRESS)/i.test(name)) packed = true;
    const range = `${raw}:${rawSize}`;
    if (runs && rawSize > 4096 && !measured.has(range)) {
      measured.add(range);
      if (entropy(b.subarray(raw, raw + rawSize)) > 7.2) packed = true;
    }
  }
  const offset = (rva: number) => {
    const s = map.find((x) => rva >= x.va && rva < x.va + x.size);
    if (!s || rva - s.va >= s.rawSize) throw new Error("an address outside the file");
    return s.raw + (rva - s.va);
  };
  const libs: string[] = [], names: string[] = [];
  const thunks = (rva: number) => {
    const step = wide ? 8 : 4;
    for (let at = offset(rva); ; at += step) {
      if (seen.size >= MAX_NAMES || ++steps > MAX_STEPS) {
        cut = true;
        break;
      }
      const value = wide ? Number(d.getBigUint64(at, true)) : d.getUint32(at, true);
      if (value === 0) break;
      const byOrdinal = wide ? value >= 2 ** 63 : value >= 2 ** 31;
      if (!byOrdinal) seen.add(cstr(b, offset(value) + 2));
    }
  };
  const dir = (i: number) => (i < dirCount ? d.getUint32(dirs + i * 8, true) : 0);
  if (dir(1) !== 0) {
    for (let at = offset(dir(1)); ; at += 20) {
      if (libs.length >= MAX_LIBS) {
        cut = true;
        break;
      }
      const lookup = d.getUint32(at, true), name = d.getUint32(at + 12, true), first = d.getUint32(at + 16, true);
      if (name === 0) break;
      libs.push(cstr(b, offset(name)).toLowerCase());
      thunks(lookup || first);
    }
  }
  if (dir(13) !== 0) {
    for (let at = offset(dir(13)); ; at += 32) {
      if (libs.length >= MAX_LIBS) {
        cut = true;
        break;
      }
      // attribute bit 0: the fields are addresses in the image; without it, old linkers wrote full addresses
      const base = (d.getUint32(at, true) & 1) === 1 ? 0 : imageBase;
      const name = d.getUint32(at + 4, true), table = d.getUint32(at + 16, true);
      if (name === 0) break;
      libs.push(cstr(b, offset(name - base)).toLowerCase());
      thunks(table - base);
    }
  }
  return { libs, names: [...seen], packed, cut };
}

/** The functions a Linux library or program (ELF, 64-bit) takes from others: the undefined dynamic symbols. */
export function elfImports(b: Uint8Array): Imports {
  const d = view(b);
  if (b[4] !== 2 || b[5] !== 1) throw new Error("not a 64-bit little-endian ELF");
  const shoff = Number(d.getBigUint64(0x28, true)), entry = d.getUint16(0x3a, true), count = d.getUint16(0x3c, true);
  const section = (i: number) => {
    const s = shoff + i * entry;
    return { type: d.getUint32(s + 4, true), at: Number(d.getBigUint64(s + 24, true)), size: Number(d.getBigUint64(s + 32, true)), link: d.getUint32(s + 40, true) };
  };
  const names = new Set<string>();
  const packed = count === 0;
  let cut = count > 1000, steps = 0;
  for (let i = 0; i < Math.min(count, 1000); i++) {
    const s = section(i);
    if (s.type !== 11) continue; // SHT_DYNSYM
    const strings = section(s.link);
    for (let at = s.at; at + 24 <= s.at + s.size; at += 24) {
      if (names.size >= MAX_NAMES || ++steps > MAX_STEPS) {
        cut = true;
        break;
      }
      const name = d.getUint32(at, true), defined = d.getUint16(at + 6, true) !== 0;
      if (name !== 0 && !defined) names.add(cstr(b, strings.at + name));
    }
  }
  return { libs: [], names: [...names], packed, cut };
}

const NET_LIBS = /^(ws2_32|wsock32|winhttp|wininet|urlmon|dnsapi|websocket)\.dll$/;
const GROUPS: { code: string; says: string; names: RegExp }[] = [
  { code: "static_process", says: "starts other programs", names: /^(CreateProcess[AW]|CreateProcessAsUser[AW]|WinExec|ShellExecute(Ex)?[AW]|_?w?system|_w?popen|popen|execv[pe]*|execl[pe]*|posix_spawnp?)$/ },
  { code: "static_inject", says: "writes into other processes", names: /^(WriteProcessMemory|CreateRemoteThread(Ex)?|VirtualAllocEx|NtWriteVirtualMemory|process_vm_writev|ptrace)$/ },
  { code: "static_persist", says: "can write to the registry or add a service", names: /^(RegSetValue(Ex)?[AW]|RegSetKeyValue[AW]|CreateService[AW])$/ },
  { code: "static_secrets", says: "decrypts data Windows protects for the user, such as saved passwords", names: /^CryptUnprotectData$/ },
];
const NET_NAMES = /^(socket|connect|getaddrinfo|gethostbyname|curl_easy_\w+|URLDownloadToFile[AW])$/;

const PIECE = 1 << 24, OVERLAP = 1024;

/** Web addresses written in the program, as plain or two-byte text. */
function hosts(b: Uint8Array): string[] {
  const found = new Set<string>();
  // In pieces: one string cannot hold a large program. The overlap keeps an address on a boundary whole.
  for (let from = 0; from < b.length; from += PIECE) {
    const latin = new TextDecoder("latin1").decode(b.subarray(from, from + PIECE + OVERLAP));
    for (const text of [latin, latin.replace(/\0/g, "")]) {
      for (const m of text.matchAll(/https?:\/\/([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g)) {
        const host = m[1]!.toLowerCase();
        if (host.length > 253) continue;
        // addresses every Windows program carries in its manifest or signature
        if (!/(^|\.)(microsoft\.com|w3\.org|openxmlformats\.org|digicert\.com|sectigo\.com|globalsign\.com|verisign\.com|usertrust\.com)$/.test(host)) found.add(host);
        if (found.size >= 8) return [...found];
      }
    }
  }
  return [...found];
}

/** The notes about one program. `network`: the pack says it uses the network, so that alone is not worth a note. */
export function readProgram(path: string, b: Uint8Array, network: boolean): Finding[] {
  const out: Finding[] = [];
  const note = (code: string, message: string) => out.push({ code, message, path });
  let imports: Imports | null = null;
  try {
    imports = b[0] === 0x7f ? elfImports(b) : peImports(b);
  } catch (e) {
    note("static_unreadable", `its list of functions could not be read (${(e as Error).message})`);
  }
  if (imports) {
    if (imports.packed) note("static_packed", "its code is packed or encrypted, so what it does cannot be read");
    else if (imports.names.length === 0 && imports.libs.length === 0) note("static_packed", "it lists no functions at all: it may look them all up while it runs");
    if (imports.cut) note("static_unreadable", "it has more imports than are read: not all of it was looked at");
    const netLibs = imports.libs.filter((l) => NET_LIBS.test(l));
    const netNames = imports.names.filter((n) => NET_NAMES.test(n));
    if (!network && (netLibs.length > 0 || netNames.length > 0)) note("static_network", `uses the network (${[...netLibs, ...netNames].slice(0, 5).join(", ")}) but the pack does not say so`);
    for (const g of GROUPS) {
      const hit = [...new Set(imports.names.filter((n) => g.names.test(n)))];
      if (hit.length > 0) note(g.code, `${g.says} (${hit.slice(0, 4).join(", ")})`);
    }
  }
  const web = hosts(b);
  if (web.length > 0) note("static_urls", `web addresses written in it: ${web.join(", ")}`);
  return out;
}
