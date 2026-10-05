import type { AppContext } from "../context.ts";
import { trafficStoreKind } from "../env.ts";
import { AeQueryError, aeQuery, rangeWhere } from "./traffic/ae.ts";

export interface UptimePoint {
  t: number;
  /** Average response time of the checks that answered, or null. */
  ms: number | null;
  checks: number;
  down: number;
}

export interface Change {
  ts: number;
  status: string;
}

/**
 * Share of [from, to) the site wasn't down, from its state changes. Null
 * when nothing is known yet.
 */
export function availability(
  changes: readonly Change[],
  before: Change | null,
  from: number,
  to: number,
): number | null {
  if (!before && !changes.length) return null;
  const ordered = [...changes].sort((a, b) => a.ts - b.ts);
  let down = 0;
  let since: number | null = before?.status === "down" ? from : null;
  for (const c of ordered) {
    const t = Math.min(Math.max(c.ts, from), to);
    if (c.status === "down" && since === null) since = t;
    if (c.status !== "down" && since !== null) {
      down += t - since;
      since = null;
    }
  }
  if (since !== null) down += to - since;
  return Math.round((1 - down / (to - from)) * 10_000) / 100;
}

/** Response times from the uptime dataset; null where history isn't available (local runs). */
export async function uptimeSeries(
  c: AppContext,
  siteId: string,
  from: number,
  to: number,
  bucketMs: number,
): Promise<UptimePoint[] | null> {
  const cfg = c.var.config;
  if (trafficStoreKind(cfg) === "dev" || !cfg.CF_ACCOUNT_ID || !cfg.CF_API_TOKEN) return null;
  const minutes = Math.floor(bucketMs / 60_000);
  if (minutes < 1) throw new AeQueryError("invalid bucket");
  const answered = "double1 >= 0";
  const query = aeQuery({
    accountId: cfg.CF_ACCOUNT_ID,
    apiToken: cfg.CF_API_TOKEN,
    dataset: cfg.UPTIME_DATASET,
    cache: caches.default,
  });
  const rows = await query(
    `SELECT toUnixTimestamp(toStartOfInterval(timestamp, INTERVAL '${minutes}' MINUTE)) AS t, sumIf(_sample_interval * double1, ${answered}) AS total, sumIf(_sample_interval, ${answered}) AS answered, SUM(_sample_interval) AS checks, sumIf(_sample_interval, blob1 = 'down') AS down FROM ${cfg.UPTIME_DATASET} WHERE ${rangeWhere(siteId, from, to)} GROUP BY t ORDER BY t`,
    60,
  );
  return rows.map((r) => {
    const answeredN = Number(r.answered ?? 0) || 0;
    return {
      t: (Number(r.t) || 0) * 1000,
      ms: answeredN ? Math.round((Number(r.total) || 0) / answeredN) : null,
      checks: Math.round(Number(r.checks) || 0),
      down: Math.round(Number(r.down) || 0),
    };
  });
}
