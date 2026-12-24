/**
 * Analytics Engine read side (SPEC §7). The SQL API has no bind parameters,
 * so every interpolated value is either a fixed column name or validated
 * here: site ids must be UUIDv7, numbers must be integers. Results are cached
 * per Cloudflare location to stay inside 10,000 queries/day (ADR 0009).
 */
import {
  aeColumn,
  idSchema,
  type LiveRow,
  type SeriesPoint,
  type TopRow,
  type TrafficAudience,
  type TrafficDimension,
  type TrafficStore,
  type TrafficSummary,
} from "@soc/shared";

export class AeQueryError extends Error {
  override name = "AeQueryError";
}

const DATASET_RE = /^[a-z][a-z0-9_]{0,62}$/;
const c = aeColumn;
const weighted = `_sample_interval * ${c("count")}`;

function site(siteId: string): string {
  if (!idSchema.safeParse(siteId).success) throw new AeQueryError("invalid site id");
  return `'${siteId}'`;
}

function int(n: number, label: string): number {
  if (!Number.isSafeInteger(n) || n < 0) throw new AeQueryError(`invalid ${label}`);
  return n;
}

const seconds = (ms: number, label: string) => int(Math.floor(ms / 1000), label);

export function rangeWhere(siteId: string, from: number, to: number): string {
  return `index1 = ${site(siteId)} AND timestamp >= toDateTime(${seconds(from, "from")}) AND timestamp < toDateTime(${seconds(to, "to")})`;
}

const sumIf = (cond: string) => `sumIf(${weighted}, ${cond})`;

export const sql = {
  summary: (ds: string, siteId: string, from: number, to: number) =>
    `SELECT ${sumIf(`${c("kind")} = 'pageview'`)} AS pageviews, ${sumIf(`${c("kind")} = 'request'`)} AS requests, ${sumIf(`${c("bot")} != 'human'`)} AS bots, ${sumIf(`${c("rules")} != ''`)} AS attacks FROM ${ds} WHERE ${rangeWhere(siteId, from, to)}`,
  visitors: (ds: string, siteId: string, from: number, to: number) =>
    `SELECT count(DISTINCT ${c("visitor")}) AS visitors FROM ${ds} WHERE ${rangeWhere(siteId, from, to)} AND ${c("kind")} = 'pageview' AND ${c("visitor")} != ''`,
  series: (ds: string, siteId: string, from: number, to: number, bucketMs: number) => {
    const minutes = int(bucketMs / 60_000, "bucket");
    if (minutes < 1) throw new AeQueryError("invalid bucket");
    return `SELECT toUnixTimestamp(toStartOfInterval(timestamp, INTERVAL '${minutes}' MINUTE)) AS t, ${sumIf(`${c("kind")} = 'pageview'`)} AS pageviews, ${sumIf(`${c("kind")} = 'request'`)} AS requests, ${sumIf(`${c("bot")} != 'human'`)} AS bots, ${sumIf(`${c("rules")} != ''`)} AS attacks FROM ${ds} WHERE ${rangeWhere(siteId, from, to)} GROUP BY t ORDER BY t`;
  },
  top: (
    ds: string,
    siteId: string,
    from: number,
    to: number,
    dim: TrafficDimension,
    audience: TrafficAudience,
    limit: number,
  ) => {
    const col = c(dim);
    const conds = [rangeWhere(siteId, from, to)];
    if (dim !== "path") conds.push(`${col} != ''`);
    if (audience === "humans") conds.push(`${c("bot")} = 'human'`);
    if (audience === "bots") conds.push(`${c("bot")} != 'human'`);
    return `SELECT ${col} AS key, SUM(${weighted}) AS n FROM ${ds} WHERE ${conds.join(" AND ")} GROUP BY key ORDER BY n DESC, key ASC LIMIT ${int(limit, "limit")}`;
  },
  live: (ds: string, siteId: string, limit: number) =>
    `SELECT toUnixTimestamp(timestamp) AS ts, ${c("source")} AS source, ${c("kind")} AS kind, ${c("path")} AS path, ${c("country")} AS country, ${c("asn")} AS asn, ${c("bot")} AS bot, ${c("botName")} AS botName, ${c("device")} AS device, ${c("method")} AS method, ${c("status")} AS status, ${c("rules")} AS rules FROM ${ds} WHERE index1 = ${site(siteId)} AND timestamp > NOW() - INTERVAL '1' DAY ORDER BY timestamp DESC LIMIT ${int(limit, "limit")}`,
  last: (ds: string, siteId: string) =>
    `SELECT ${c("source")} AS source, toUnixTimestamp(max(timestamp)) AS ts FROM ${ds} WHERE index1 = ${site(siteId)} AND timestamp > NOW() - INTERVAL '90' DAY GROUP BY source`,
};

type Row = Record<string, unknown>;
export type QueryFn = (query: string, ttlS: number) => Promise<Row[]>;

const num = (v: unknown) => Number(v ?? 0) || 0;
const str = (v: unknown) => (typeof v === "string" ? v : String(v ?? ""));

export interface AeOptions {
  accountId: string;
  apiToken: string;
  dataset: string;
  fetch?: typeof fetch;
  cache?: Cache;
}

/** POSTs SQL to the Analytics Engine API, caching responses for ttlS seconds. */
export function aeQuery(opts: AeOptions): QueryFn {
  const doFetch = opts.fetch ?? fetch;
  return async (query, ttlS) => {
    const cacheKey = `https://api-cache.internal/ae/${await digest(query)}`;
    const cache = opts.cache;
    const hit = cache ? await cache.match(cacheKey) : undefined;
    if (hit) return ((await hit.json()) as { data: Row[] }).data;
    const res = await doFetch(
      `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(opts.accountId)}/analytics_engine/sql`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${opts.apiToken}` },
        body: `${query} FORMAT JSON`,
        signal: AbortSignal.timeout(8000),
      },
    );
    if (!res.ok) throw new AeQueryError(`Analytics Engine query failed (${res.status})`);
    const body = (await res.json()) as { data?: Row[] };
    const data = Array.isArray(body.data) ? body.data : [];
    if (cache) {
      await cache.put(
        cacheKey,
        Response.json({ data }, { headers: { "cache-control": `max-age=${ttlS}` } }),
      );
    }
    return data;
  };
}

async function digest(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}

const TTL = { report: 60, live: 10 } as const;

export function aeStore(dataset: string, query: QueryFn): TrafficStore {
  if (!DATASET_RE.test(dataset)) throw new AeQueryError("invalid dataset");
  return {
    async summary(siteId, from, to): Promise<TrafficSummary> {
      const [[s], [v]] = await Promise.all([
        query(sql.summary(dataset, siteId, from, to), TTL.report),
        query(sql.visitors(dataset, siteId, from, to), TTL.report),
      ]);
      return {
        pageviews: num(s?.pageviews),
        visitors: num(v?.visitors),
        requests: num(s?.requests),
        botRequests: num(s?.bots),
        attacks: num(s?.attacks),
      };
    },
    async series(siteId, from, to, bucketMs): Promise<SeriesPoint[]> {
      const rows = await query(sql.series(dataset, siteId, from, to, bucketMs), TTL.report);
      return rows.map((r) => ({
        t: num(r.t) * 1000,
        pageviews: num(r.pageviews),
        requests: num(r.requests),
        bots: num(r.bots),
        attacks: num(r.attacks),
      }));
    },
    async top(siteId, from, to, dim, audience, limit): Promise<TopRow[]> {
      const rows = await query(
        sql.top(dataset, siteId, from, to, dim, audience, limit),
        TTL.report,
      );
      return rows.map((r) => ({ key: str(r.key), n: num(r.n) }));
    },
    async live(siteId, limit): Promise<LiveRow[]> {
      const rows = await query(sql.live(dataset, siteId, limit), TTL.live);
      return rows.map((r) => ({
        ts: num(r.ts) * 1000,
        source: str(r.source),
        kind: str(r.kind),
        path: str(r.path),
        country: str(r.country),
        asn: str(r.asn),
        bot: str(r.bot),
        botName: str(r.botName),
        device: str(r.device),
        method: str(r.method),
        status: num(r.status),
        rules: str(r.rules),
      }));
    },
    async lastSeen(siteId) {
      const rows = await query(sql.last(dataset, siteId), TTL.live);
      return rows
        .map((r) => ({ source: str(r.source), ts: num(r.ts) * 1000 }))
        .filter((r) => r.ts > 0);
    },
  };
}
