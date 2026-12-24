/**
 * Telling routine requests from ones worth sending whole. Shared by the
 * connectors that see every request (edge connector, Node SDK).
 */
import type { ServerEvent } from "./events.ts";

const SUSPICIOUS_QUERY =
  /['"<>;(){}`$\\]|\.\.|%2e%2e|%27|%22|%3c|%3e|%00|union\s|select\s|<script|jndi:/i;
/** Injections that need no special character: id=1 or 1=1 */
const BARE_LOGIC = /\b(or|and)\s+(not\s+)?\d+\s*(=|like\b)|\border\s+by\s+\d/i;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function decodeSafe(s: string): string {
  const spaced = s.replace(/\+/g, " ");
  try {
    return `${s} ${decodeURIComponent(spaced)}`;
  } catch {
    return `${s} ${spaced}`;
  }
}

/**
 * Worth sending on its own, query and all: errors, writes and suspicious
 * addresses. Everything else is routine and may be folded into counts.
 */
export function needsDetail(e: ServerEvent): boolean {
  if (e.type !== "request") return true;
  // An unknown status (Next.js middleware runs before the page) says nothing either way.
  if ((e.status ?? 200) >= 400) return true;
  if (!SAFE_METHODS.has((e.method ?? "GET").toUpperCase())) return true;
  const odd = (s: string | undefined) => {
    if (!s) return false;
    const plain = decodeSafe(s);
    return SUSPICIOUS_QUERY.test(plain) || BARE_LOGIC.test(plain);
  };
  return odd(e.query) || odd(e.path);
}

/** Routine requests that share these fields become one event with a count. */
export function bucketKey(e: ServerEvent): string {
  return [e.ip, e.method, e.path, e.status, e.ua, e.country, e.asn].join("|");
}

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
