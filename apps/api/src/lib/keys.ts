import { randomBytes, sha256Hex, toBase64Url, toHex } from "./crypto.ts";

/**
 * Site keys (SPEC §6, §12). Prefixes let secret scanners spot leaks.
 * pk_live_ is public; sk_live_ is shown once and stored only as SHA-256.
 */
export function newPublicKey(): string {
  return `pk_live_${toHex(randomBytes(12))}`;
}

export function newSecretKey(): string {
  return `sk_live_${toBase64Url(randomBytes(32))}`;
}

export function hashSecretKey(secret: string): Promise<string> {
  return sha256Hex(secret);
}

export function newVerifyToken(): string {
  return toHex(randomBytes(16));
}
