import { hmacBase64Url, randomBytes } from "./crypto.ts";

/**
 * Our own backup codes (ADR 0007). Crockford base32 without I, L, O or U, so
 * codes read aloud or copied by hand survive. 10 symbols x 5 bits = 50 bits.
 */
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const SYMBOLS = 10;
export const BACKUP_CODE_COUNT = 10;
export const BACKUP_CODE_BITS = SYMBOLS * Math.log2(ALPHABET.length);

const LOOKALIKES: Record<string, string> = { I: "1", L: "1", O: "0" };

/** 256 is a multiple of 32, so `byte & 31` is uniform. */
function randomCode(): string {
  const symbols = Array.from(randomBytes(SYMBOLS), (b) => ALPHABET[b & 31] ?? "0").join("");
  return `${symbols.slice(0, 5)}-${symbols.slice(5)}`;
}

export function generateBackupCodes(count = BACKUP_CODE_COUNT): string[] {
  const codes = new Set<string>();
  while (codes.size < count) codes.add(randomCode());
  return [...codes];
}

/** Canonical form of what a person typed, or null if it cannot be a code. */
export function normalizeBackupCode(input: string): string | null {
  const cleaned = input
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/[ILO]/g, (ch) => LOOKALIKES[ch] ?? ch);
  if (cleaned.length !== SYMBOLS) return null;
  for (const ch of cleaned) if (!ALPHABET.includes(ch)) return null;
  return cleaned;
}

/**
 * HMAC-SHA-256 keyed by the server secret (a pepper) and bound to the user.
 * A leaked database alone is not enough to brute-force the 50-bit codes.
 */
export function hashBackupCode(
  secret: string,
  userId: string,
  normalized: string,
): Promise<string> {
  return hmacBase64Url(secret, `backup:v2:${userId}:${normalized}`);
}
