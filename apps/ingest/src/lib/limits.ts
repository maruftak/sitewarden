import type { Env } from "../env.ts";

/**
 * Per-IP and per-key limits (SPEC §8 step 3). Uses the Workers Rate Limiting
 * bindings when present; otherwise a best-effort sliding window in this
 * isolate's memory (zero cost, per-isolate). ADR 0008.
 */
export const IP_LIMIT = { limit: 30, periodMs: 10_000 } as const;
export const KEY_LIMIT = { limit: 600, periodMs: 60_000 } as const;
const MAX_TRACKED = 5_000;

const windows = new Map<string, number[]>();

export function memoryLimit(
  key: string,
  limit: number,
  periodMs: number,
  now = Date.now(),
): boolean {
  const hits = (windows.get(key) ?? []).filter((t) => now - t < periodMs);
  if (hits.length >= limit) {
    windows.set(key, hits);
    return false;
  }
  hits.push(now);
  if (!windows.has(key) && windows.size >= MAX_TRACKED) {
    const oldest = windows.keys().next().value;
    if (oldest !== undefined) windows.delete(oldest);
  }
  windows.set(key, hits);
  return true;
}

export function resetMemoryLimits(): void {
  windows.clear();
}

async function allowed(
  binding: RateLimit | undefined,
  key: string,
  fallback: { limit: number; periodMs: number },
): Promise<boolean> {
  if (binding) return (await binding.limit({ key })).success;
  return memoryLimit(key, fallback.limit, fallback.periodMs);
}

const ipLimited = async (env: Env, key: string) =>
  (await allowed(env.LIMIT_IP, key, IP_LIMIT)) ? 0 : IP_LIMIT.periodMs / 1000;
const keyLimited = async (env: Env, key: string) =>
  (await allowed(env.LIMIT_KEY, key, KEY_LIMIT)) ? 0 : KEY_LIMIT.periodMs / 1000;

/*
 * Each returns the retry delay in seconds, or 0 when the request may proceed.
 * Public keys are public: browser beacons, refused calls and signed calls are
 * counted apart, so nobody can use up a site's allowance for real events and
 * blind its monitoring.
 */

/** Browser beacons: per visitor address and per site. */
export async function beaconLimit(env: Env, ip: string, publicKey: string): Promise<number> {
  return (await ipLimited(env, `ip:${ip}`)) || (await keyLimited(env, `key:${publicKey}`));
}

/** Calls whose signature checked out, per site and kind of call. */
export const signedLimit = (env: Env, kind: "events" | "lists", publicKey: string) =>
  keyLimited(env, `${kind}:${publicKey}`);

/** Calls that were refused, per address. */
export const rejectedLimit = (env: Env, ip: string) => ipLimited(env, `refused:${ip}`);
