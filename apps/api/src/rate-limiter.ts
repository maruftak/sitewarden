import { DurableObject } from "cloudflare:workers";

export interface RateLimitResult {
  ok: boolean;
  retryAfterS: number;
}

/**
 * Sliding-window limiter, one instance per key. Counters normally live in
 * memory only: zero storage writes against the free tier. An idle instance
 * is evicted after a minute or two, which resets its window, so limits on
 * guessing (codes, recovery) are `durable`: written down, and cleared by an
 * alarm once the window has passed.
 */
export class RateLimiter extends DurableObject {
  private hits: number[] = [];
  private loaded = false;

  async hit(limit: number, windowMs: number, durable = false): Promise<RateLimitResult> {
    if (durable && !this.loaded) {
      this.hits = (await this.ctx.storage.get<number[]>("hits")) ?? [];
      this.loaded = true;
    }
    const now = Date.now();
    this.hits = this.hits.filter((t) => now - t < windowMs);
    if (this.hits.length >= limit) {
      const oldest = this.hits[0] ?? now;
      return { ok: false, retryAfterS: Math.max(1, Math.ceil((oldest + windowMs - now) / 1000)) };
    }
    this.hits.push(now);
    if (durable) {
      await this.ctx.storage.put("hits", this.hits);
      await this.ctx.storage.setAlarm(now + windowMs);
    }
    return { ok: true, retryAfterS: 0 };
  }

  override async alarm(): Promise<void> {
    this.hits = [];
    await this.ctx.storage.deleteAll();
  }
}

export interface LimitRule {
  key: string;
  limit: number;
  windowMs: number;
  /** Survives an idle limiter being evicted (guessing limits). */
  durable?: boolean;
}

export async function checkLimits(
  ns: DurableObjectNamespace<RateLimiter>,
  rules: LimitRule[],
): Promise<RateLimitResult> {
  for (const r of rules) {
    const stub = ns.get(ns.idFromName(r.key));
    const res = await stub.hit(r.limit, r.windowMs, r.durable);
    if (!res.ok) return res;
  }
  return { ok: true, retryAfterS: 0 };
}
