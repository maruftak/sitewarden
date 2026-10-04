/**
 * Sealed channel configuration (SPEC §7: tokens and webhook URLs encrypted
 * with AES-GCM, key in a Worker secret). The key is derived with HKDF so the
 * secret is never used directly, and the org and channel ids are
 * authenticated data: a ciphertext copied into another row won't open.
 */
const enc = new TextEncoder();
const dec = new TextDecoder();
const VERSION = "v1";

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromB64url(s: string): Uint8Array {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

const keys = new Map<string, Promise<CryptoKey>>();

function keyFor(secret: string): Promise<CryptoKey> {
  if (secret.length < 32) throw new Error("ENCRYPTION_KEY must be at least 32 characters");
  let k = keys.get(secret);
  if (!k) {
    k = crypto.subtle
      .importKey("raw", enc.encode(secret), "HKDF", false, ["deriveKey"])
      .then((base) =>
        crypto.subtle.deriveKey(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: enc.encode("soc-notify"),
            info: enc.encode("channel-config:v1"),
          },
          base,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"],
        ),
      );
    keys.set(secret, k);
  }
  return k;
}

export async function seal(secret: string, aad: string, plaintext: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: enc.encode(aad) },
      await keyFor(secret),
      enc.encode(plaintext),
    ),
  );
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return `${VERSION}.${b64url(out)}`;
}

export class SealError extends Error {
  override name = "SealError";
}

export async function open(secret: string, aad: string, sealed: string): Promise<string> {
  const [version, data] = sealed.split(".");
  if (version !== VERSION || !data) throw new SealError("Unknown sealed format");
  const bytes = fromB64url(data);
  try {
    const pt = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytes.subarray(0, 12), additionalData: enc.encode(aad) },
      await keyFor(secret),
      bytes.subarray(12),
    );
    return dec.decode(pt);
  } catch {
    throw new SealError("Could not open sealed value");
  }
}

/** Authenticated data for a channel row. */
export const channelAad = (orgId: string, channelId: string) => `channel:${orgId}:${channelId}`;
