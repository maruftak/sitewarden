import { matchesAny, type ListEntry, type ListSubject } from "@soc/detections";
import { ingestBase, signedHeaders, type SendConfig } from "./send.ts";

/** How often each isolate asks for the site's lists. */
export const REFRESH_MS = 60_000;
const MAX_ENTRIES = 1000;
const MATCHES: ReadonlySet<string> = new Set(["ip", "cidr", "asn", "country", "user_agent"]);

export interface Lists {
  allow: ListEntry[];
  block: ListEntry[];
}

let lists: Lists | null = null;
let fetchedAt = 0;
let refreshing: Promise<void> | null = null;

/** Test hook: forget this isolate's lists. */
export function resetLists(): void {
  lists = null;
  fetchedAt = 0;
  refreshing = null;
}

/** The site's allow and block lists, signed like event uploads. Null when unavailable. */
export async function fetchLists(cfg: SendConfig): Promise<Lists | null> {
  try {
    const res = await fetch(`${ingestBase(cfg)}/v1/blocklist`, {
      headers: await signedHeaders(cfg, ""),
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { entries?: unknown };
    if (!Array.isArray(data.entries)) return null;
    const out: Lists = { allow: [], block: [] };
    for (const raw of data.entries.slice(0, MAX_ENTRIES)) {
      if (!raw || typeof raw !== "object") continue;
      const { kind, match, value, expiresAt } = raw as Record<string, unknown>;
      if (kind !== "allow" && kind !== "block") continue;
      if (typeof match !== "string" || !MATCHES.has(match) || typeof value !== "string") continue;
      out[kind].push({
        match: match as ListEntry["match"],
        value,
        expiresAt: typeof expiresAt === "number" ? expiresAt : null,
      });
    }
    return out;
  } catch {
    return null;
  }
}

/**
 * Block mode (SPEC §11): should this request get a 403? Decides with the
 * lists this isolate already has and refreshes them in the background, so no
 * visitor ever waits on the network. With no lists yet, everyone passes
 * (fail open). Allow entries win over blocks.
 */
export function shouldBlock(
  cfg: SendConfig,
  ctx: ExecutionContext,
  subject: ListSubject,
  now = Date.now(),
): boolean {
  if (now - fetchedAt >= REFRESH_MS && !refreshing) {
    fetchedAt = now;
    refreshing = fetchLists(cfg)
      .then((fresh) => {
        if (fresh) lists = fresh;
      })
      .finally(() => {
        refreshing = null;
      });
    ctx.waitUntil(refreshing);
  }
  if (!lists) return false;
  if (matchesAny(subject, lists.allow, now)) return false;
  return matchesAny(subject, lists.block, now);
}
