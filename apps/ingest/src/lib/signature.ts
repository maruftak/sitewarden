import { INGEST_LIMITS } from "@soc/shared";
import { constantTimeEqual, hmacHex, sha256Hex } from "./crypto.ts";

/**
 * Server-event signatures (SPEC §6 Method 4, ADR 0008).
 *
 * The platform stores only SHA-256(sk_live_...), so that hash is the HMAC key:
 *   X-Signature = hex(HMAC-SHA256(key = hex(SHA-256(sk)), `${X-Timestamp}.${body}`))
 * SDKs derive the key once from the secret with signingKeyFromSecret().
 */
export function signingKeyFromSecret(secretKey: string): Promise<string> {
  return sha256Hex(secretKey);
}

export function signBody(signingKey: string, timestamp: string, body: string): Promise<string> {
  return hmacHex(signingKey, `${timestamp}.${body}`);
}

export type SignatureCheck = { ok: true } | { ok: false; reason: "stale" | "bad_signature" };

export async function verifySignature(
  signingKey: string,
  timestamp: string | undefined,
  signature: string | undefined,
  body: string,
  now: number,
): Promise<SignatureCheck> {
  const ts = Number(timestamp);
  if (
    !timestamp ||
    !/^\d{1,15}$/.test(timestamp) ||
    Math.abs(now - ts) > INGEST_LIMITS.hmacMaxSkewMs
  )
    return { ok: false, reason: "stale" };
  if (!signature || !/^[0-9a-f]{64}$/.test(signature))
    return { ok: false, reason: "bad_signature" };
  const expected = await signBody(signingKey, timestamp, body);
  return constantTimeEqual(expected, signature)
    ? { ok: true }
    : { ok: false, reason: "bad_signature" };
}
