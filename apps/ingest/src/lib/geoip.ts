/**
 * Country and ASN for events whose connector couldn't supply them (the
 * WordPress plugin, the log agent, Node off Cloudflare). Without this the
 * geo login rules — AUTH-005 (new country) and AUTH-006 (impossible travel) —
 * and the "hosting provider" label never fire on those sites.
 *
 * Only auth events are enriched, and only when they arrive without a country,
 * so the cost falls on rare login events, not ordinary traffic. The lookup is
 * awaited (unlike crawler verification) because detection runs on the same
 * batch and needs the country now; a per-IP cache means a run of logins from
 * one address costs a single lookup, and a Worker-cache entry carries it across
 * invocations. Team Cymru's data barely changes, so the entry lives for a week.
 */
import { lookupOrigin, type Origin } from "@soc/net";
import type { DetectionEvent } from "@soc/detections";
import type { WaitUntil } from "../env.ts";

const TTL_S = 7 * 86_400;
/** DoH lookups cost subrequests (50 per invocation on the free plan). */
export const MAX_GEO_LOOKUPS_PER_INVOCATION = 5;

const cacheUrl = (ip: string) => `https://ingest-cache.internal/origin/${encodeURIComponent(ip)}`;

export interface GeoCheck {
  dohUrl?: string;
  ctx: WaitUntil;
  /** Shared across one invocation so a batch can't exhaust subrequests. */
  budget: { left: number };
  /** Per-invocation memo: the same address is looked up once per batch. */
  seen: Map<string, Origin | null>;
}

/** Which events are worth a lookup: account activity that arrived without a country. */
export function needsGeo(e: Pick<DetectionEvent, "type" | "country">): boolean {
  return !e.country && (e.type.startsWith("auth.") || e.type.startsWith("account."));
}

/** The origin for an address, from the batch memo, the cache, or one new lookup. */
export async function originFor(ip: string, check: GeoCheck): Promise<Origin | null> {
  const memo = check.seen.get(ip);
  if (memo !== undefined) return memo;

  const cache = caches.default;
  const hit = await cache.match(cacheUrl(ip));
  if (hit) {
    const cached = (await hit.json()) as Origin | null;
    check.seen.set(ip, cached);
    return cached;
  }
  if (check.budget.left <= 0) return null;
  check.budget.left -= 1;

  let origin: Origin | null;
  try {
    origin = await lookupOrigin(ip, check.dohUrl);
  } catch {
    // Resolver unreachable: don't guess and don't cache a miss.
    return null;
  }
  check.seen.set(ip, origin);
  check.ctx.waitUntil(
    cache.put(
      cacheUrl(ip),
      Response.json(origin, { headers: { "cache-control": `max-age=${TTL_S}` } }),
    ),
  );
  return origin;
}

/** Fills in a login event's country and ASN when the connector left them out. */
export async function enrichGeo(
  e: { ip: string; country?: string; asn?: string | number },
  check: GeoCheck,
): Promise<void> {
  const origin = await originFor(e.ip, check);
  if (!origin) return;
  if (e.country === undefined && origin.country !== undefined) e.country = origin.country;
  if (e.asn === undefined && origin.asn !== undefined) e.asn = origin.asn;
}
