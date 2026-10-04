import { INGEST_LIMITS } from "./limits.ts";

/**
 * Query-string redaction (SPEC §6, §8). Values of sensitive keys become
 * [REDACTED]; attack payloads in other keys are kept so analysts can see the
 * technique. The result is capped at 1 KB.
 */
const SENSITIVE = /pass|pwd|token|secret|key|auth|session|card|cvv|cvc|iban|email|otp|code|sig/i;
export const REDACTED = "[REDACTED]";

function decodeKey(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return raw;
  }
}

export function redactQuery(
  query: string,
  maxBytes: number = INGEST_LIMITS.queryStringMaxBytes,
): string {
  const q = query.startsWith("?") ? query.slice(1) : query;
  if (!q) return "";
  const out = q
    .split("&")
    .map((pair) => {
      const eq = pair.indexOf("=");
      if (eq < 0) return pair;
      const key = pair.slice(0, eq);
      return SENSITIVE.test(decodeKey(key)) ? `${key}=${REDACTED}` : pair;
    })
    .join("&");
  return truncateUtf8(out, maxBytes);
}

const enc = new TextEncoder();
const dec = new TextDecoder();

/** Cuts a string to at most maxBytes of UTF-8 without splitting a character. */
export function truncateUtf8(s: string, maxBytes: number): string {
  const bytes = enc.encode(s);
  if (bytes.length <= maxBytes) return s;
  return dec.decode(bytes.subarray(0, maxBytes)).replace(/�$/, "");
}
