import { DurableObject } from "cloudflare:workers";
import type { ServerEvent } from "@soc/shared";
import type { Env } from "./index.ts";
import { isUrgent, loginPaths } from "./events.ts";
import { Folder } from "./fold.ts";
import { sendConfig, sendEvents } from "./send.ts";

const URGENT_INTERVAL_MS = 10_000;
const MAX_BUCKETS = 2_000;
const MAX_HELD = 5_000;
/** This many requests from one address in a minute can't wait for the next routine send. */
const BUSY_PER_MINUTE = 200;
const MINUTE_MS = 60_000;

/**
 * One buffer per connector, on the customer's own account (ADR 0004 §2).
 * Routine traffic is folded into counts and sent every few minutes; urgent
 * events go within ten seconds. Held in memory: an eviction loses at most one
 * interval of routine counts, never the customer's site.
 */
export class EventBuffer extends DurableObject<Env> {
  private folded = new Folder();
  private held: ServerEvent[] = [];
  private lastUrgentSend = 0;
  private hasUrgent = false;
  /** Nothing sent yet since this buffer started: the first visit shows up at once. */
  private fresh = true;
  private busy = { since: 0, byIp: new Map<string, number>() };

  async add(events: ServerEvent[]): Promise<void> {
    const logins = loginPaths(this.env.LOGIN_PATHS);
    const now = Date.now();
    for (const e of events) {
      if (isUrgent(e, logins)) {
        this.hold(e);
        this.hasUrgent = true;
      } else if (e.type === "pageview") {
        this.hold(e);
      } else {
        this.folded.add(e);
        if (this.isBusy(e, now)) this.hasUrgent = true;
      }
    }
    if (this.fresh || (this.hasUrgent && now - this.lastUrgentSend >= URGENT_INTERVAL_MS)) {
      this.lastUrgentSend = now;
      await this.flush();
    } else if (this.folded.size >= MAX_BUCKETS) {
      await this.flush();
    }
    if (this.held.length || this.folded.size)
      await this.schedule(this.hasUrgent ? URGENT_INTERVAL_MS : this.flushMs());
  }

  override async alarm(): Promise<void> {
    await this.flush();
    if (this.held.length || this.folded.size) await this.schedule(this.flushMs());
  }

  /** Sends everything held; undeliverable events are kept (bounded) for the next try. */
  async flush(): Promise<void> {
    const events = [...this.held, ...this.folded.drain()];
    this.held = [];
    this.hasUrgent = false;
    if (!events.length) return;
    this.fresh = false;
    const failed = await sendEvents(sendConfig(this.env), events);
    for (const e of failed) this.hold(e);
  }

  stats(): { held: number; buckets: number } {
    return { held: this.held.length, buckets: this.folded.size };
  }

  /** A flood is made of ordinary requests: notice it before the next routine send. */
  private isBusy(e: ServerEvent, now: number): boolean {
    if (now - this.busy.since >= MINUTE_MS) this.busy = { since: now, byIp: new Map() };
    const n = (this.busy.byIp.get(e.ip) ?? 0) + (e.count ?? 1);
    if (this.busy.byIp.size < MAX_BUCKETS || this.busy.byIp.has(e.ip)) this.busy.byIp.set(e.ip, n);
    return n >= BUSY_PER_MINUTE;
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
