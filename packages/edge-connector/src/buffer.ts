import { DurableObject } from "cloudflare:workers";
import type { ServerEvent } from "@soc/shared";
import type { Env } from "./index.ts";
import { bucketKey, isUrgent, loginPaths } from "./events.ts";
import { sendEvents } from "./send.ts";

const URGENT_INTERVAL_MS = 10_000;
const MAX_BUCKETS = 2_000;
const MAX_HELD = 5_000;

/**
 * One buffer per connector, on the customer's own account (ADR 0004 §2).
 * Routine traffic is folded into counts and sent every few minutes; urgent
 * events go within ten seconds. Held in memory: an eviction loses at most one
 * interval of routine counts, never the customer's site.
 */
export class EventBuffer extends DurableObject<Env> {
  private buckets = new Map<string, ServerEvent>();
  private held: ServerEvent[] = [];
  private lastUrgentSend = 0;
  private hasUrgent = false;

  async add(events: ServerEvent[]): Promise<void> {
    const logins = loginPaths(this.env.LOGIN_PATHS);
    for (const e of events) {
      if (isUrgent(e, logins)) {
        this.hold(e);
        this.hasUrgent = true;
      } else if (e.type === "pageview") {
        this.hold(e);
      } else {
        const key = bucketKey(e);
        const b = this.buckets.get(key);
        if (b) b.count = (b.count ?? 1) + (e.count ?? 1);
        else this.buckets.set(key, { ...e, query: undefined, count: e.count ?? 1 });
      }
    }
    const now = Date.now();
    if (this.hasUrgent && now - this.lastUrgentSend >= URGENT_INTERVAL_MS) {
      this.lastUrgentSend = now;
      await this.flush();
    } else if (this.buckets.size >= MAX_BUCKETS) {
      await this.flush();
    }
    await this.schedule(this.hasUrgent ? URGENT_INTERVAL_MS : this.flushMs());
  }

  override async alarm(): Promise<void> {
    await this.flush();
    if (this.held.length || this.buckets.size) await this.schedule(this.flushMs());
  }

  /** Sends everything held; undeliverable events are kept (bounded) for the next try. */
  async flush(): Promise<void> {
    const events = [...this.held, ...this.buckets.values()];
    this.held = [];
    this.buckets.clear();
    this.hasUrgent = false;
    if (!events.length) return;
    const failed = await sendEvents(
      {
        ingestUrl: this.env.INGEST_URL,
        siteKey: this.env.SITE_KEY,
        secretKey: this.env.SECRET_KEY,
      },
      events,
    );
    for (const e of failed) this.hold(e);
  }

  stats(): { held: number; buckets: number } {
    return { held: this.held.length, buckets: this.buckets.size };
  }

  private hold(e: ServerEvent): void {
    if (this.held.length >= MAX_HELD) this.held.shift();
    this.held.push(e);
  }

  private flushMs(): number {
    const minutes = Number(this.env.FLUSH_MINUTES ?? "5");
    return (Number.isFinite(minutes) && minutes >= 1 ? minutes : 5) * 60_000;
  }

  /** At most one pending alarm; an earlier one wins. */
  private async schedule(inMs: number): Promise<void> {
    const at = Date.now() + inMs;
    const current = await this.ctx.storage.getAlarm();
    if (current === null || current > at) await this.ctx.storage.setAlarm(at);
  }
}
