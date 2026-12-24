/**
 * Local-development mirror of the Analytics Engine "traffic" dataset.
 * Analytics Engine has no local query API, so with DEV_TRAFFIC_MIRROR=1 the
 * ingest Worker also writes here, and the API reads it through the same
 * TrafficStore contract. Both Workers refuse the mirror when deployed
 * (ADR 0009). Site-indexed like Analytics Engine; the API proves site
 * ownership (forSite) before any read.
 */
import { and, desc, eq, gte, lt, max, ne, sql, type SQL } from "drizzle-orm";
import type { DrizzleD1Database } from "drizzle-orm/d1";
import { index, integer, real, sqliteTable, text } from "drizzle-orm/sqlite-core";
import {
  PAGE_KIND,
  topVisits,
  VIEW_KIND,
  visitCounts,
  visitTotals,
  type LiveRow,
  type SeriesPoint,
  type TopRow,
  type TrafficAudience,
  type TrafficDimension,
  type TrafficFields,
  type TrafficStore,
  type TrafficSummary,
} from "@soc/shared";

const blob = (name: string) => text(name).notNull().default("");

export const devTraffic = sqliteTable(
  "dev_traffic",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    siteId: text("site_id").notNull(),
    ts: integer("ts").notNull(),
    source: blob("source"),
    kind: blob("kind"),
    path: blob("path"),
    country: blob("country"),
    asn: blob("asn"),
    bot: blob("bot"),
    device: blob("device"),
    statusClass: blob("status_class"),
    visitor: blob("visitor"),
    referrer: blob("referrer"),
    method: blob("method"),
    botName: blob("bot_name"),
    rules: blob("rules"),
    count: real("count").notNull().default(1),
    durationMs: real("duration_ms").notNull().default(0),
    bytes: real("bytes").notNull().default(0),
    status: integer("status").notNull().default(0),
  },
  (t) => [index("dev_traffic_site_ts").on(t.siteId, t.ts)],
);

const num = (v: unknown) => Number(v ?? 0);

export interface DevTraffic extends TrafficStore {
  insert(siteId: string, ts: number, fields: TrafficFields): Promise<void>;
}

const DAY_MS = 86_400_000;

export function createDevTraffic(db: DrizzleD1Database): DevTraffic {
  const t = devTraffic;
  const inRange = (siteId: string, from: number, to: number): SQL =>
    and(eq(t.siteId, siteId), gte(t.ts, from), lt(t.ts, to)) as SQL;
  const sumIf = (cond: SQL) => sql<number>`coalesce(sum(case when ${cond} then ${t.count} end), 0)`;
  const isView = sql`${t.kind} = ${VIEW_KIND}`;
  const isServed = sql`${t.kind} = ${PAGE_KIND} and ${t.bot} = 'human'`;
  const isRequest = sql`${t.kind} in ('request', ${PAGE_KIND})`;
  const bucketOf = (ms: number) => sql<number>`cast(${t.ts} / ${ms} as integer) * ${ms}`;
  const visitRow = (r: { t: number; views: number; served: number }) => ({
    t: num(r.t),
    views: num(r.views),
    served: num(r.served),
  });
  const distinct = (cond: SQL) =>
    sql<number>`count(distinct case when ${cond} and ${t.visitor} != '' then ${t.visitor} end)`;

  return {
    async insert(siteId, ts, f) {
      await db.insert(t).values({ siteId, ts, ...f });
    },

    async summary(siteId, from, to): Promise<TrafficSummary> {
      const day = bucketOf(DAY_MS);
      const days = await db
        .select({
          t: day,
          views: sumIf(isView),
          served: sumIf(isServed),
          viewers: distinct(isView),
          guests: distinct(isServed),
          requests: sumIf(isRequest),
          botRequests: sumIf(sql`${t.bot} != 'human'`),
          attacks: sumIf(sql`${t.rules} != ''`),
        })
        .from(t)
        .where(inRange(siteId, from, to))
        .groupBy(day);
      const total = (key: "requests" | "botRequests" | "attacks") =>
        days.reduce((n, d) => n + num(d[key]), 0);
      return {
        ...visitTotals(
          days.map(visitRow),
          days.flatMap((d) => [
            { t: num(d.t), kind: VIEW_KIND, visitors: num(d.viewers) },
            { t: num(d.t), kind: PAGE_KIND, visitors: num(d.guests) },
          ]),
        ),
        requests: total("requests"),
        botRequests: total("botRequests"),
        attacks: total("attacks"),
      };
    },

    async series(siteId, from, to, bucketMs): Promise<SeriesPoint[]> {
      const bucket = bucketOf(bucketMs);
      const rows = await db
        .select({
          t: bucket,
          views: sumIf(isView),
          served: sumIf(isServed),
          requests: sumIf(isRequest),
          bots: sumIf(sql`${t.bot} != 'human'`),
          attacks: sumIf(sql`${t.rules} != ''`),
        })
        .from(t)
        .where(inRange(siteId, from, to))
        .groupBy(bucket)
        .orderBy(bucket);
      const pageviews = visitCounts(rows.map(visitRow));
      return rows.map((r, i) => ({
        t: num(r.t),
        pageviews: pageviews[i] ?? 0,
        requests: num(r.requests),
        bots: num(r.bots),
        attacks: num(r.attacks),
      }));
    },

    async top(
      siteId,
      from,
      to,
      dimension: TrafficDimension,
      audience: TrafficAudience,
      limit,
    ): Promise<TopRow[]> {
      const col = t[dimension];
      const conds: SQL[] = [inRange(siteId, from, to)];
      if (dimension !== "path") conds.push(ne(col, ""));
      if (audience === "bots") conds.push(ne(t.bot, "human"));
      const n = sql<number>`sum(${t.count})`;
      if (audience === "humans") {
        // Visits, counted once: the snippet's if it ran at all, else pages served.
        const views = sumIf(isView);
        const served = sumIf(isServed);
        const rows = await db
          .select({ key: col, views, served })
          .from(t)
          .where(and(...conds, eq(t.bot, "human"), sql`${t.kind} in (${VIEW_KIND}, ${PAGE_KIND})`))
          .groupBy(col)
          .orderBy(desc(views), desc(served), col)
          .limit(limit);
        return topVisits(
          rows.map((r) => ({ key: r.key, views: num(r.views), served: num(r.served) })),
        );
      }
      const rows = await db
        .select({ key: col, n })
        .from(t)
        .where(and(...conds))
        .groupBy(col)
        .orderBy(desc(n), col)
        .limit(limit);
      return rows.map((r) => ({ key: r.key, n: num(r.n) }));
    },

    async live(siteId, limit): Promise<LiveRow[]> {
      const rows = await db
        .select()
        .from(t)
        .where(eq(t.siteId, siteId))
        .orderBy(desc(t.ts), desc(t.id))
        .limit(limit);
      return rows.map((r) => ({
        ts: r.ts,
        source: r.source,
        kind: r.kind,
        path: r.path,
        country: r.country,
        asn: r.asn,
        bot: r.bot,
        botName: r.botName,
        device: r.device,
        method: r.method,
        status: r.status,
        rules: r.rules,
      }));
    },

    async lastSeen(siteId) {
      const rows = await db
        .select({ source: t.source, ts: max(t.ts) })
        .from(t)
        .where(eq(t.siteId, siteId))
        .groupBy(t.source);
      return rows.flatMap((r) => (r.ts === null ? [] : [{ source: r.source, ts: r.ts }]));
    },
  };
}
