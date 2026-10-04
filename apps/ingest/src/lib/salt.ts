import type { Env, WaitUntil } from "../env.ts";
import { sha256Hex, toHex } from "./crypto.ts";

const SALT_TTL_S = 48 * 3600;
const memo = new Map<string, string>();

export function utcDay(now: number): string {
  return new Date(now).toISOString().slice(0, 10);
}

/**
 * Today's salt (SPEC §6: rotated daily, deleted after). Created lazily by the
 * first request of the UTC day; KV expiry deletes it 48 hours later. Two
 * locations racing at midnight may briefly use different salts, which only
 * splits a visitor count, never links days.
 */
export async function dailySalt(env: Env, ctx: WaitUntil, now = Date.now()): Promise<string> {
  const day = utcDay(now);
  const cached = memo.get(day);
  if (cached) return cached;
  const key = `salt:${day}`;
  let salt = await env.SALTS.get(key);
  if (!salt) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    salt = toHex(bytes);
    ctx.waitUntil(env.SALTS.put(key, salt, { expirationTtl: SALT_TTL_S }));
  }
  memo.clear();
  memo.set(day, salt);
  return salt;
}

export function resetSaltMemo(): void {
  memo.clear();
}

/** Plausible-style daily visitor id: unlinkable across days and sites. */
export async function visitorHash(
  salt: string,
  siteId: string,
  ip: string,
  ua: string,
): Promise<string> {
  return (await sha256Hex(`${salt}|${siteId}|${ip}|${ua}`)).slice(0, 16);
}
