/**
 * Uptime (SPEC §10): every verified site is fetched like a browser would,
 * at least every 5 minutes. Each check is one Analytics Engine point; D1
 * only hears about changes (state plus the downtime log), and channels hear
 * when a site goes down and when it comes back.
 */
import { eq } from "drizzle-orm";
import { createDb, NotFoundError, schema, type SiteRef, type UptimeRow } from "@soc/db";
import { DnsError, safeFetch, UnsafeTargetError } from "@soc/net";
import { newId } from "@soc/shared";
import { jobsConfig, type Env, type JobsConfig } from "../env.ts";
import { notifyChannels } from "../lib/notify.ts";

/** Sites per run: 3 subrequests each (DoH A + AAAA + fetch), with room for re-checks. */
export const UPTIME_PER_RUN = 10;
/** Each site at least every 5 minutes; slower only when more sites than fit. */
export const MIN_BUCKETS = 5;
export const SLOW_MS = 4_000;
const TIMEOUT_MS = 10_000;
export const SITES_KEY = "uptime:sites";
/**
 * Checks run every 5 minutes, but a response-time point goes to Analytics
 * Engine once per 15 (and on every change): 96 points a site a day keeps the
 * dataset inside the free-tier budget (scripts/budget-sim.ts).
 */
export const POINT_EVERY_MIN = 15;

export type Status = "up" | "down" | "degraded";

export interface Probe {
  status: Status;
  latencyMs: number | null;
  code: number | null;
  reason: string | null;
}

function failure(err: unknown): string {
  if (err instanceof UnsafeTargetError) return err.message;
  if (err instanceof DnsError) return "We couldn't look up the domain";
  if (err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError")) {
    return `No answer within ${TIMEOUT_MS / 1000} seconds`;
  }
  return "The connection failed";
}

/** One check of the home page, through the SSRF guard. */
export async function probe(domain: string, dohUrl?: string, slowMs = SLOW_MS): Promise<Probe> {
  try {
    const res = await safeFetch(`https://${domain}/`, {
      dohUrl,
      timeoutMs: TIMEOUT_MS,
      maxBytes: 1024,
    });
    if (res.status >= 500) {
      return {
        status: "down",
        latencyMs: res.elapsedMs,
        code: res.status,
        reason: `The server answered ${res.status}`,
      };
    }
    const slow = res.elapsedMs > slowMs;
    return {
      status: slow ? "degraded" : "up",
      latencyMs: res.elapsedMs,
      code: res.status,
      reason: slow ? `Slow: ${res.elapsedMs} ms to answer` : null,
    };
  } catch (err) {
    return { status: "down", latencyMs: null, code: null, reason: failure(err) };
  }
}

/** Verified sites, cached in KV by the hourly job (one KV read per minute instead of a D1 scan). */
export async function siteList(env: Env): Promise<SiteRef[]> {
  return (await env.INTEL.get<SiteRef[]>(SITES_KEY, "json")) ?? refreshSiteList(env);
}

export async function refreshSiteList(env: Env): Promise<SiteRef[]> {
  const list = await createDb(env).jobs.verifiedSites(5000);
  await env.INTEL.put(SITES_KEY, JSON.stringify(list), { expirationTtl: 3 * 3600 });
  return list;
}

/** This minute's share of the sites. */
export function bucket<T>(list: readonly T[], minute: number): T[] {
  const buckets = Math.max(MIN_BUCKETS, Math.ceil(list.length / UPTIME_PER_RUN));
  return list.filter((_, i) => i % buckets === minute % buckets).slice(0, UPTIME_PER_RUN);
}

function minutes(ms: number): string {
  const m = Math.max(1, Math.round(ms / 60_000));
  return m < 120 ? `${m} minute${m === 1 ? "" : "s"}` : `${Math.round(m / 60)} hours`;
}

async function record(env: Env, site: SiteRef, prev: UptimeRow | undefined, now: number, p: Probe) {
  const scope = await createDb(env).forOrg(site.orgId).forSite(site.siteId);
  const state = { status: p.status, since: now, lastLatencyMs: p.latencyMs };
  if (prev)
    await scope.update(schema.uptimeState, state, eq(schema.uptimeState.siteId, site.siteId));
  else await scope.insert(schema.uptimeState, state);
  await scope.insert(schema.uptimeChanges, {
    id: newId(now),
    ts: now,
    status: p.status,
    latencyMs: p.latencyMs,
    reason: p.reason,
  });
}

async function tell(
  env: Env,
  config: JobsConfig,
  site: SiteRef,
  prev: UptimeRow,
  p: Probe,
  now: number,
) {
  const down = p.status === "down";
  if (!down && prev.status !== "down") return;
  await notifyChannels(
    env,
    config,
    site.orgId,
    {
      kind: down ? "down" : "up",
      title: down ? `${site.domainAscii} isn't responding` : `${site.domainAscii} is back up`,
      severity: "high",
      summary: down
        ? `${p.reason ?? "It stopped answering"}. We'll tell you when it's back.`
        : `It was down for about ${minutes(now - prev.since)}.`,
      site: site.domainAscii,
      url: `${config.appOrigin}/o/${site.orgId}/sites/${site.siteId}/uptime`,
    },
    "high",
    now,
  );
}

export async function checkUptime(
  env: Env,
  now: number,
): Promise<{ checked: number; changed: number }> {
  const config = jobsConfig(env);
  const batch = bucket(await siteList(env), Math.floor(now / 60_000));
  if (!batch.length) return { checked: 0, changed: 0 };
  const states = new Map(
    (await createDb(env).jobs.uptimeStates(batch)).map((s) => [s.siteId, s] as const),
  );
  const results = await Promise.all(batch.map((s) => probe(s.domainAscii, config.dohUrl)));
  let changed = 0;
  for (const [i, site] of batch.entries()) {
    const prev = states.get(site.siteId);
    let result = results[i] as Probe;
    // One failure can be a blip: look again before calling a site down.
    if (result.status === "down" && prev && prev.status !== "down") {
      result = await probe(site.domainAscii, config.dohUrl);
    }
    const minute = Math.floor(now / 60_000);
    if (prev?.status !== result.status || minute % POINT_EVERY_MIN < MIN_BUCKETS) {
      env.UPTIME?.writeDataPoint({
        indexes: [site.siteId],
        blobs: [result.status],
        doubles: [result.latencyMs ?? -1, result.code ?? 0],
      });
    }
    if (prev?.status === result.status) continue;
    try {
      await record(env, site, prev, now, result);
      changed += 1;
      if (prev) await tell(env, config, site, prev, result, now);
    } catch (err) {
      // One customer's site must never stop the others' from being checked.
      // The list is up to an hour old, so a site may have been deleted since.
      if (!(err instanceof NotFoundError))
        console.error("uptime record failed", err instanceof Error ? err.name : "unknown");
    }
  }
  return { checked: batch.length, changed };
}
