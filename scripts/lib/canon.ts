// Canonical JSON and ed25519 over it: the same contract as the gateway's Atlas signing and the launcher's hz-atlas
// canon.rs (keys sorted at every level, no whitespace, arrays keep order). Payloads use no floats.
// Copied from horizonmods6-backend packages/domain until both live in shared/contracts.
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v ?? null)).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const o = value as Record<string, unknown>;
    const parts = Object.keys(o)
      .filter((k) => o[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`);
    return `{${parts.join(",")}}`;
  }
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new TypeError("index payloads hold integers only");
  const s = JSON.stringify(value);
  if (s === undefined) throw new TypeError("value is not representable in JSON");
  return s;
}

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64");
const unb64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const SPKI_PREFIX = Uint8Array.from([0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);

/** A raw 32-byte ed25519 public key (as in the launcher's keys.rs) as SPKI. */
export function spkiFromRaw(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(SPKI_PREFIX.length + raw.length);
  out.set(SPKI_PREFIX);
  out.set(raw, SPKI_PREFIX.length);
  return out;
}

export async function signCanonical(value: unknown, privatePkcs8B64: string): Promise<string> {
  const key = await crypto.subtle.importKey("pkcs8", unb64(privatePkcs8B64), "Ed25519", false, ["sign"]);
  return b64(new Uint8Array(await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(canonicalJson(value)))));
}

export async function verifyCanonical(value: unknown, signatureB64: string, publicRaw: Uint8Array): Promise<boolean> {
  const key = await crypto.subtle.importKey("spki", spkiFromRaw(publicRaw), "Ed25519", false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, unb64(signatureB64), new TextEncoder().encode(canonicalJson(value)));
}

export type Envelope = { index: IndexPayload; keyId: string; signature: string };
export type IndexPayload = { kind: "horizon.index"; schema: 1; seq: number; issuedAt: string; expiresAt: string; source: { repo: string; run: string }; mods: IndexMod[] };
export type Revoked = { at: string; reason: string; ref?: string } | null;
export type FileHash = { path: string; sha256: string; size: number };
export type Release = {
  rev: string; channel: string; builds: string[]; archive: { sha256: string; size: number; at: string }; files: FileHash[];
  review: { approvedBy: string | null; approvedAt: string; checkRun: string | null } | null; revoked: Revoked; authorSig: null;
  /** Yanked or its mod deleted: not offered any more, installed copies keep working. Can change both ways; revoked cannot. */
  withdrawn?: boolean;
};
export type IndexMod = { ident: string; revoked: Revoked; releases: Release[] };

/** Public index keys by id: keys/index-public.json, `{ "index-1": "<base64 of the raw 32-byte key>" }`. */
export async function verifyEnvelope(env: Envelope, keys: Record<string, string>): Promise<boolean> {
  const raw = keys[env.keyId];
  if (!raw || env.index?.kind !== "horizon.index") return false;
  return verifyCanonical(env.index, env.signature, unb64(raw));
}
