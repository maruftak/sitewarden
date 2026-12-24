/**
 * Hourly rollups (SPEC §7): 13 months of history beyond Analytics Engine's
 * retention, for reports. One set of queries covers every site; org ids come
 * from D1, never from analytics data.
 */
import { createDb, type RollupRow, type SiteRef } from "@soc/db";
import { AE_SERVED, AE_VIEW, aeColumn as c, idSchema, topVisits, visitTotals } from "@soc/shared";
import { jobsConfig, type Env, type TrafficSource } from "../env.ts";
import { siteList } from "./uptime.ts";

export const HOUR_MS = 3_600_000;
const TOP = 5;
/** Local mirror: four queries a site, inside the 50-query free limit. */
const DEV_SITES_PER_RUN = 10;

type Ae = Extract<TrafficSource, { kind: "ae" }>;
type AeRow = Record<string, unknown>;

const num = (v: unknown) => Number(v ?? 0) || 0;

async function aeSql(ae: Ae, query: string): Promise<AeRow[]> {
  const res = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${encodeURIComponent(ae.accountId)}/analytics_engine/sql`,
    {
      method: "POST",
      headers: { authorization: `Bearer ${ae.apiToken}` },
      body: `${query} FORMAT JSON`,
      signal: AbortSignal.timeout(15_000),
    },
  );
  if (!res.ok) throw new Error(`Analytics Engine query failed (${res.status})`);
  const body = (await res.json()) as { data?: AeRow[] };
  return Array.isArray(body.data) ? body.data : [];
}

/** Top N keys per site from (site, key, views, served) rows, most visited first. */
function topPerSite(rows: AeRow[]): Map<string, [string, number][]> {
  const bySite = new Map<string, { key: string; views: number; served: number }[]>();
  for (const r of rows) {
    const site = String(r.site ?? "");
    const list = bySite.get(site) ?? [];
    if (list.length < TOP)
      list.push({ key: String(r.key ?? ""), views: num(r.views), served: num(r.served) });
    bySite.set(site, list);
  }
  return new Map(
    [...bySite].map(([site, list]) => [site, topVisits(list).map((t) => [t.key, t.n])]),
  );
}

export function rollupQueries(dataset: string, from: number, to: number) {
  if (!/^[a-z][a-z0-9_]{0,62}$/.test(dataset)) throw new Error("invalid dataset");
  const w = `_sample_interval * ${c("count")}`;
  const range = `timestamp >= toDateTime(${Math.floor(from / 1000)}) AND timestamp < toDateTime(${Math.floor(to / 1000)})`;
  const visit = `${c("bot")} = 'human' AND (${AE_VIEW} OR ${AE_SERVED})`;
  const top = (key: string) =>
    `SELECT index1 AS site, ${key} AS key, sumIf(${w}, ${AE_VIEW}) AS views, sumIf(${w}, ${AE_SERVED}) AS served FROM ${dataset} WHERE ${range} AND ${visit} AND ${key} != '' GROUP BY site, key ORDER BY views DESC, served DESC LIMIT 5000`;
  return {
    totals: `SELECT index1 AS site, sumIf(${w}, ${AE_VIEW}) AS views, sumIf(${w}, ${AE_SERVED}) AS served, sumIf(${w}, ${c("bot")} != 'human') AS bots, sumIf(${w}, ${c("rules")} != '') AS attacks FROM ${dataset} WHERE ${range} GROUP BY site`,
    visitors: `SELECT index1 AS site, ${c("kind")} AS kind, count(DISTINCT ${c("visitor")}) AS visitors FROM ${dataset} WHERE ${range} AND (${AE_VIEW} OR ${AE_SERVED}) AND ${c("visitor")} != '' GROUP BY site, kind`,
    countries: top(c("country")),
    paths: top(c("path")),
  };
}

async function fromAnalytics(
  ae: Ae,
  sites: SiteRef[],
  from: number,
  to: number,
): Promise<RollupRow[]> {
  const q = rollupQueries(ae.dataset, from, to);
  const [totals, visitors, countries, paths] = await Promise.all([
    aeSql(ae, q.totals),
    aeSql(ae, q.visitors),
    aeSql(ae, q.countries),
    aeSql(ae, q.paths),
  ]);
  const owner = new Map(sites.map((s) => [s.siteId, s.orgId]));
  const peopleOf = new Map<string, { t: number; kind: string; visitors: number }[]>();
  for (const r of visitors) {
    const list = peopleOf.get(String(r.site)) ?? [];
    list.push({ t: from, kind: String(r.kind), visitors: num(r.visitors) });
    peopleOf.set(String(r.site), list);
  }
  const topCountries = topPerSite(countries);
  const topPaths = topPerSite(paths);
  return totals.flatMap((r) => {
    const siteId = String(r.site ?? "");
    const orgId = owner.get(siteId);
    if (!orgId || !idSchema.safeParse(siteId).success) return [];
    const seen = visitTotals(
      [{ t: from, views: num(r.views), served: num(r.served) }],
      peopleOf.get(siteId) ?? [],
    );
    return [
      {
        orgId,
        siteId,
        hour: from,
        pageviews: Math.round(seen.pageviews),
        visitors: Math.round(seen.visitors),
        botRequests: Math.round(num(r.bots)),
        attackEvents: Math.round(num(r.attacks)),
        topCountries: topCountries.get(siteId) ?? [],
        topPaths: topPaths.get(siteId) ?? [],
      },
    ];
  });
}

async function fromDevMirror(
  env: Env,
  sites: SiteRef[],
  from: number,
  to: number,
): Promise<RollupRow[]> {
  const dev = createDb(env).devTraffic;
  const rows: RollupRow[] = [];
  for (const s of sites.slice(0, DEV_SITES_PER_RUN)) {
    const sum = await dev.summary(s.siteId, from, to);
    if (!sum.pageviews && !sum.requests) continue;
    const [countries, paths] = await Promise.all([
      dev.top(s.siteId, from, to, "country", "humans", TOP),
      dev.top(s.siteId, from, to, "path", "humans", TOP),
    ]);
    rows.push({
      orgId: s.orgId,
      siteId: s.siteId,
      hour: from,
      pageviews: sum.pageviews,
      visitors: sum.visitors,
      botRequests: sum.botRequests,
      attackEvents: sum.attacks,
      topCountries: countries.map((t) => [t.key, t.n]),
      topPaths: paths.map((t) => [t.key, t.n]),
    });
  }
  return rows;
}

/** Rolls up the hour before `now`. Re-running an hour changes nothing. */
export async function rollupHour(env: Env, now: number): Promise<number> {
  const { traffic } = jobsConfig(env);
  if (traffic.kind === "none") return 0;
  const to = now - (now % HOUR_MS);
  const from = to - HOUR_MS;
  const sites = await siteList(env);
  if (!sites.length) return 0;
  const rows =
    traffic.kind === "ae"
      ? await fromAnalytics(traffic, sites, from, to)
      : await fromDevMirror(env, sites, from, to);
  return createDb(env).jobs.insertRollups(rows);
}
