/**
 * Block mode for the Node connector. Off by default; when on, the middleware
 * turns away addresses on the site's block list (set from the dashboard, with
 * allow entries winning) with a 403, the same as the Cloudflare connector and
 * the WordPress plugin.
 *
 * Safety first: the check is synchronous against an in-memory copy of the list
 * (no lookup in the request path), the list is refreshed in the background, and
 * everything fails open — a list that hasn't loaded, a fetch that failed, or any
 * error means the request is allowed through, never wrongly blocked.
 */

export type ListMatch = "ip" | "cidr" | "asn" | "country" | "user_agent";

export interface ListEntry {
  match: ListMatch;
  value: string;
  expiresAt?: number | null;
}

export interface Lists {
  allow: ListEntry[];
  block: ListEntry[];
}

export interface Subject {
  ip?: string;
  ua?: string;
}

/** How often each process asks the ingest API for the site's lists. */
export const REFRESH_MS = 60_000;
const MAX_ENTRIES = 1000;
const MATCHES = new Set<ListMatch>(["ip", "cidr", "asn", "country", "user_agent"]);

/** Parses the ingest API's `{ entries: [...] }` into allow and block lists. */
export function parseLists(data: unknown): Lists {
  const out: Lists = { allow: [], block: [] };
  const entries = (data as { entries?: unknown })?.entries;
  if (!Array.isArray(entries)) return out;
  for (const raw of entries.slice(0, MAX_ENTRIES)) {
    if (!raw || typeof raw !== "object") continue;
    const { kind, match, value, expiresAt } = raw as Record<string, unknown>;
    if (kind !== "allow" && kind !== "block") continue;
    if (typeof match !== "string" || !MATCHES.has(match as ListMatch)) continue;
    if (typeof value !== "string") continue;
    out[kind].push({
      match: match as ListMatch,
      value,
      expiresAt: typeof expiresAt === "number" ? expiresAt : null,
    });
  }
  return out;
}

function v4(ip: string): number | null {
  const p = ip.split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((n, x) => n * 256 + Number(x), 0) >>> 0;
}

function v6(ip: string): bigint | null {
  if (!ip.includes(":")) return null;
  if (ip.split("::").length > 2) return null;
  const [head = "", tail = ""] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const gaps = 8 - h.length - t.length;
  if (gaps < 0 || (gaps === 0 && ip.includes("::"))) return null;
  const groups = [...h, ...Array(gaps).fill("0"), ...t];
  if (groups.length !== 8) return null;
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

/** Whether `ip` is inside `cidr` (IPv4 or IPv6). Mirrors the engine's rule. */
export function inCidr(ip: string, cidr: string): boolean {
  const [base = "", bitsRaw = ""] = cidr.split("/");
  const bits = Number(bitsRaw);
  const a4 = v4(ip);
  const b4 = v4(base);
  if (a4 !== null && b4 !== null) {
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (a4 & mask) >>> 0 === (b4 & mask) >>> 0;
  }
  const a6 = v6(ip);
  const b6 = v6(base);
  if (a6 === null || b6 === null || !Number.isInteger(bits) || bits < 0 || bits > 128) return false;
  const shift = BigInt(128 - bits);
  return a6 >> shift === b6 >> shift;
}

function matches(s: Subject, e: ListEntry, now: number): boolean {
  if (e.expiresAt && e.expiresAt <= now) return false;
  switch (e.match) {
    case "ip":
      return Boolean(s.ip) && s.ip?.toLowerCase() === e.value.toLowerCase();
    case "cidr":
      return Boolean(s.ip) && inCidr(s.ip ?? "", e.value);
    case "user_agent":
      return (
        Boolean(s.ua) &&
        e.value.length >= 3 &&
        (s.ua ?? "").toLowerCase().includes(e.value.toLowerCase())
      );
    // A Node request carries no ASN or country, so those entries never match here.
    default:
      return false;
  }
}

/** True only when a block entry matches and no allow entry does. */
export function blockedBy(s: Subject, lists: Lists, now = Date.now()): boolean {
  if (!lists.block.some((e) => matches(s, e, now))) return false;
  return !lists.allow.some((e) => matches(s, e, now));
}

/**
 * Holds the site's lists in memory and keeps them fresh. `blocked()` is
 * synchronous and safe to call on every request; it never waits on the network
 * and never throws.
 */
export class BlockGuard {
  private lists: Lists | null = null;
  private fetchedAt = 0;
  private refreshing: Promise<void> | null = null;

  constructor(
    private load: () => Promise<Lists | null>,
    private onError?: (err: Error) => void,
  ) {
    // Warm it up straight away so blocking starts working quickly.
    void this.refresh();
  }

  private refresh(): Promise<void> {
    if (this.refreshing) return this.refreshing;
    this.refreshing = this.load()
      .then((fresh) => {
        if (fresh) {
          this.lists = fresh;
          this.fetchedAt = Date.now();
        }
      })
      .catch((err: unknown) => {
        this.onError?.(err instanceof Error ? err : new Error(String(err)));
      })
      .finally(() => {
        this.refreshing = null;
      });
    return this.refreshing;
  }

  blocked(subject: Subject): boolean {
    try {
      if (Date.now() - this.fetchedAt > REFRESH_MS) void this.refresh();
      return this.lists ? blockedBy(subject, this.lists) : false;
    } catch {
      return false;
    }
  }
}
