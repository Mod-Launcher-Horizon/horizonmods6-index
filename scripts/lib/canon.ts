// Canonical JSON and ed25519 over it: the same contract as the gateway's Atlas signing and the launcher's hz-atlas
// canon.rs (keys sorted at every level, no whitespace, arrays keep order). Payloads use no floats.
// Copied from horizonmods6-backend packages/domain until both live in shared/contracts.
import { askAgain } from "./gateway.js";

export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v ?? null)).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const o = value as Record<string, unknown>;
    const parts = Object.keys(o)
      .filter((k) => o[k] !== undefined)
      // JS sorts by UTF-16 units and the launcher by UTF-8 bytes: the same order only for ASCII, which every field name is.
      .map((k) => { if (!/^[\x20-\x7e]+$/.test(k)) throw new TypeError(`field name ${JSON.stringify(k)} is not plain ASCII`); return k; })
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`);
    return `{${parts.join(",")}}`;
  }
  if (typeof value === "number" && !Number.isSafeInteger(value)) throw new TypeError("index payloads hold integers only");
  // A lone surrogate is written as \udXXX here but refused by the launcher's JSON parser: one such string, copied into every
  // later index, would make every index unreadable to launchers.
  if (typeof value === "string" && /\p{Cs}/u.test(value)) throw new TypeError("a string holds a lone surrogate");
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

/**
 * Production: `{ index, bundle }`, a Sigstore bundle over canonicalJson(index), signed keyless by the sign-index workflow.
 * Development and tests: `{ index, keyId, signature }`, ed25519 with a key from a key table.
 */
export type Envelope = { index: IndexPayload; bundle: unknown } | { index: IndexPayload; keyId: string; signature: string };

/** Who signs the production index: this repository's sign-index workflow on main (override with INDEX_SIGNER for a fork). */
export const SIGNER = process.env.INDEX_SIGNER ?? "https://github.com/Mod-Launcher-Horizon/horizonmods6-index/.github/workflows/sign-index.yml@refs/heads/main";
export const SIGNER_ISSUER = "https://token.actions.githubusercontent.com";
const PRODUCTION_SIGNER = "https://github.com/Mod-Launcher-Horizon/horizonmods6-index/.github/workflows/sign-index.yml@refs/heads/main";
/** The launcher's further pins on the production signer (hz-index keyless.rs): owner and repository ids, a GitHub-hosted runner, a manual or scheduled run. */
export type SignerPins = { ownerId: string; repoId: string; triggers: string[] };
export const PRODUCTION_PINS: SignerPins = { ownerId: "365477539", repoId: "1501879070", triggers: ["workflow_dispatch", "schedule"] };
// Fulcio stores these as DER UTF8Strings, and sigstore compares the raw bytes: tag 0x0c, one length byte (values are short ASCII).
const der = (s: string) => String.fromCharCode(0x0c, s.length) + s;
const oids = (p: SignerPins, trigger: string) => ({
  "1.3.6.1.4.1.57264.1.11": der("github-hosted"),
  "1.3.6.1.4.1.57264.1.15": der(p.repoId),
  "1.3.6.1.4.1.57264.1.17": der(p.ownerId),
  "1.3.6.1.4.1.57264.1.20": der(trigger),
});
export type IndexPayload = { kind: "horizon.index"; schema: 1; seq: number; issuedAt: string; expiresAt: string; source: { repo: string; run: string }; mods: IndexMod[] };
export type Revoked = { at: string; reason: string; ref?: string } | null;
export type FileHash = { path: string; sha256: string; size: number };
export type Release = {
  rev: string; channel: string; builds: string[]; archive: { sha256: string; size: number; at: string }; files: FileHash[];
  review: { approvedBy: string | null; approvedAt: string; checkRun: string | null } | null; revoked: Revoked; authorSig: null;
  /** Yanked or its mod deleted: not offered any more, installed copies keep working. Can change both ways; revoked cannot. */
  withdrawn?: boolean;
};
/** adult: for people aged 18 and over. Only there when true, and can change both ways, like the mark in the catalog. */
export type IndexMod = { ident: string; revoked: Revoked; adult?: true; releases: Release[] };

/** sigstore-js takes the expected signer for a regular expression and looks for it anywhere in the real name: `main` would also fit `main-test`. */
export const exactly = (name: string) => `^${name.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")}$`;

/**
 * Verifies either envelope. Keyless: the bundle must sign exactly canonicalJson(index), by SIGNER (identity and issuer;
 * the launcher also pins the owner id, the ref, a GitHub-hosted runner and the trigger). ed25519: `keys` is the table,
 * `{ "dev-index-1": "<base64 of the raw 32-byte key>" }`; production has none. Throws when Sigstore's public root can't be fetched:
 * nothing was checked then, and false would send people looking for somebody who changed the index.
 */
export async function verifyEnvelope(env: Envelope, keys: Record<string, string> = {}, signer = SIGNER, pins: SignerPins | null = signer === PRODUCTION_SIGNER ? PRODUCTION_PINS : null): Promise<boolean> {
  if (env.index?.kind !== "horizon.index") return false;
  if ("bundle" in env) {
    const { createVerifier } = await import("sigstore");
    // One check per allowed trigger: a policy holds one value per field.
    for (const trigger of pins ? pins.triggers : [null]) {
      // Fetches the root and reads the policy, nothing of the index.
      const verifier = await askAgain(() => createVerifier({
        certificateIdentityURI: exactly(signer), certificateIssuer: SIGNER_ISSUER, ...(pins && trigger ? { certificateOIDs: oids(pins, trigger) } : {}),
      })).catch((e: Error) => { throw new Error(`no signature was checked, because Sigstore's public root could not be fetched (${e.message}): start a new run once Sigstore answers`, { cause: e }); });
      try {
        verifier.verify(env.bundle as Parameters<typeof verifier.verify>[0], Buffer.from(canonicalJson(env.index)));
        return true;
      } catch {
        // try the next trigger
      }
    }
    return false;
  }
  const raw = keys[env.keyId];
  return !!raw && verifyCanonical(env.index, env.signature, unb64(raw));
}
