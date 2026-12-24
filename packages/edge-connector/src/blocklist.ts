import { matchesAny, type ListEntry, type ListSubject } from "@soc/detections";
import type { SiteConnection } from "@soc/shared";
import { signedHeaders } from "./send.ts";

/** How often each isolate asks for the site's lists. */
export const REFRESH_MS = 60_000;
const MAX_ENTRIES = 1000;
const MATCHES: ReadonlySet<string> = new Set(["ip", "cidr", "asn", "country", "user_agent"]);

export interface Lists {
  allow: ListEntry[];
  block: ListEntry[];
}

let lists: Lists | null = null;
/** Whether this isolate has looked for lists another one left behind. */
let looked = false;
let fetchedAt = 0;
let refreshing: Promise<void> | null = null;

/** Test hook: forget this isolate's lists. */
export function resetLists(): void {
  lists = null;
  looked = false;
  fetchedAt = 0;
  refreshing = null;
}

/** The site's allow and block lists, signed like event uploads. Null when unavailable. */
export async function fetchLists(site: SiteConnection): Promise<Lists | null> {
  try {
    const res = await fetch(`${site.endpoint}/v1/blocklist`, {
      headers: await signedHeaders(site, ""),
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

/** Kept in this Cloudflare location for a day, for isolates that start later. */
const SHARED_S = 86_400;
const sharedUrl = (site: SiteConnection) => `https://sitewarden.internal/lists/${site.siteKey}`;

async function sharedLists(site: SiteConnection): Promise<Lists | null> {
  try {
    const hit = await caches.default.match(sharedUrl(site));
    return hit ? ((await hit.json()) as Lists) : null;
  } catch {
    return null;
  }
}

async function shareLists(site: SiteConnection, fresh: Lists): Promise<void> {
  try {
    await caches.default.put(
      sharedUrl(site),
      Response.json(fresh, { headers: { "cache-control": `max-age=${SHARED_S}` } }),
    );
  } catch {
    // Only a shortcut: the next isolate fetches its own.
  }
}

/**
 * Block mode (SPEC §11): should this request get a 403? Decides with the
 * lists this isolate already has and refreshes them in the background, so no
 * visitor ever waits on our network. A new isolate starts from the lists
 * another one left in Cloudflare's local cache; with none, everyone passes
 * (fail open). Allow entries win over blocks.
 */
export async function shouldBlock(
  site: SiteConnection,
  ctx: ExecutionContext,
  subject: ListSubject,
  now = Date.now(),
): Promise<boolean> {
  if (!lists && !looked) {
    looked = true;
    lists = await sharedLists(site);
  }
  if (now - fetchedAt >= REFRESH_MS && !refreshing) {
    fetchedAt = now;
    refreshing = fetchLists(site)
      .then(async (fresh) => {
        if (!fresh) return;
        lists = fresh;
        await shareLists(site, fresh);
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
