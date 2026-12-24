import type { ServerEvent } from "@soc/shared";
import { bucketKey } from "./events.ts";

/**
 * Routine requests folded into counts (ADR 0004 §4). A folded event keeps the
 * time of its first request and how long the rest took to arrive, so the
 * platform can tell a slow trickle from a burst (ADR 0014).
 */
export class Folder {
  private buckets = new Map<string, ServerEvent>();

  add(e: ServerEvent): void {
    const key = bucketKey(e);
    const b = this.buckets.get(key);
    if (!b) {
      this.buckets.set(key, { ...e, query: undefined, count: e.count ?? 1 });
      return;
    }
    const start = Math.min(b.ts, e.ts);
    const end = Math.max(b.ts + (b.spanMs ?? 0), e.ts + (e.spanMs ?? 0));
    b.ts = start;
    b.spanMs = end - start;
    b.count = (b.count ?? 1) + (e.count ?? 1);
  }

  /** Everything folded so far; starts again empty. */
  drain(): ServerEvent[] {
    const all = [...this.buckets.values()];
    this.buckets.clear();
    return all;
  }

  get size(): number {
    return this.buckets.size;
  }
}
