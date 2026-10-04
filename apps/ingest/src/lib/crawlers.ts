/**
 * Search-engine verification (SPEC §9.1): the user agent's claim must survive
 * reverse DNS (hostname under the engine's domain) and forward DNS (that
 * hostname resolves back to the IP). Verdicts are cached for 24 hours per
 * Cloudflare location; a cache miss never delays the request.
 */
import { crawlerDomains, hostInDomains, type BotClass } from "@soc/detections";
import { DnsError, resolve, reverseDnsName } from "@soc/net";
import type { WaitUntil } from "../env.ts";

export type Verdict = "verified" | "fake";
const TTL_S = 86_400;
/** DoH lookups cost subrequests (50 per invocation on the free plan). */
export const MAX_VERIFICATIONS_PER_INVOCATION = 5;

const cacheUrl = (ip: string) => `https://ingest-cache.internal/crawler/${encodeURIComponent(ip)}`;

export async function verifyCrawler(
  ip: string,
  domains: readonly string[],
  dohUrl?: string,
): Promise<Verdict | null> {
  const ptr = reverseDnsName(ip);
  if (!ptr || domains.length === 0) return null;
  try {
    const hosts = (await resolve(ptr, "PTR", dohUrl)).filter((h) => hostInDomains(h, domains));
    const host = hosts[0];
    if (!host) return "fake";
    const forward = await resolve(host.replace(/\.$/, ""), ip.includes(":") ? "AAAA" : "A", dohUrl);
    return forward.includes(ip) ? "verified" : "fake";
  } catch (err) {
    if (err instanceof DnsError) return null; // can't tell: don't cache a guess
    throw err;
  }
}

export interface CrawlerCheck {
  dohUrl?: string;
  ctx: WaitUntil;
  /** Shared across one invocation so a batch can't exhaust subrequests. */
  budget: { left: number };
}

/** Final class for a request: verified or fake when known, otherwise unchanged. */
export async function settleBotClass(
  bot: BotClass,
  userAgent: string,
  ip: string,
  check: CrawlerCheck,
): Promise<BotClass> {
  if (bot !== "search_engine_claimed") return bot;
  const domains = crawlerDomains(userAgent);
  if (domains.length === 0 || !reverseDnsName(ip)) return bot;
  const cache = caches.default;
  const hit = await cache.match(cacheUrl(ip));
  if (hit) return (await hit.text()) === "verified" ? "search_engine" : "fake_bot";
  if (check.budget.left > 0) {
    check.budget.left -= 1;
    check.ctx.waitUntil(
      verifyCrawler(ip, domains, check.dohUrl).then(async (verdict) => {
        if (!verdict) return;
        await cache.put(
          cacheUrl(ip),
          new Response(verdict, { headers: { "cache-control": `max-age=${TTL_S}` } }),
        );
      }),
    );
  }
  return bot;
}
