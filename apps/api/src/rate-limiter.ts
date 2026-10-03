import { DurableObject } from "cloudflare:workers";

export interface RateLimitResult {
  ok: boolean;
  retryAfterS: number;
}

/**
 * Sliding-window limiter, one instance per key. Counters live in memory only:
 * zero storage writes against the free tier. An idle instance may be evicted,
 * which resets its window; an active attacker keeps it warm.
 */
export class RateLimiter extends DurableObject {
  private hits: number[] = [];

  async hit(limit: number, windowMs: number): Promise<RateLimitResult> {
    const now = Date.now();
    this.hits = this.hits.filter((t) => now - t < windowMs);
    if (this.hits.length >= limit) {
      const oldest = this.hits[0] ?? now;
      return { ok: false, retryAfterS: Math.max(1, Math.ceil((oldest + windowMs - now) / 1000)) };
    }
    this.hits.push(now);
    return { ok: true, retryAfterS: 0 };
  }
}

export interface LimitRule {
  key: string;
  limit: number;
  windowMs: number;
}

export async function checkLimits(
  ns: DurableObjectNamespace<RateLimiter>,
  rules: LimitRule[],
): Promise<RateLimitResult> {
  for (const r of rules) {
    const stub = ns.get(ns.idFromName(r.key));
    const res = await stub.hit(r.limit, r.windowMs);
    if (!res.ok) return res;
  }
  return { ok: true, retryAfterS: 0 };
}
