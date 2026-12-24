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
import type {
  LiveRow,
  SeriesPoint,
  TopRow,
  TrafficAudience,
  TrafficDimension,
  TrafficFields,
  TrafficStore,
  TrafficSummary,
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

export function createDevTraffic(db: DrizzleD1Database): DevTraffic {
  const t = devTraffic;
  const inRange = (siteId: string, from: number, to: number): SQL =>
    and(eq(t.siteId, siteId), gte(t.ts, from), lt(t.ts, to)) as SQL;
  const sumIf = (cond: SQL) => sql<number>`coalesce(sum(case when ${cond} then ${t.count} end), 0)`;

  return {
    async insert(siteId, ts, f) {
      await db.insert(t).values({ siteId, ts, ...f });
    },

    async summary(siteId, from, to): Promise<TrafficSummary> {
      const [row] = await db
        .select({
          pageviews: sumIf(sql`${t.kind} = 'pageview'`),
          visitors: sql<number>`count(distinct case when ${t.kind} = 'pageview' and ${t.visitor} != '' then ${t.visitor} end)`,
          requests: sumIf(sql`${t.kind} = 'request'`),
          botRequests: sumIf(sql`${t.bot} != 'human'`),
          attacks: sumIf(sql`${t.rules} != ''`),
        })
        .from(t)
        .where(inRange(siteId, from, to));
      return {
        pageviews: num(row?.pageviews),
        visitors: num(row?.visitors),
        requests: num(row?.requests),
        botRequests: num(row?.botRequests),
        attacks: num(row?.attacks),
      };
    },

    async series(siteId, from, to, bucketMs): Promise<SeriesPoint[]> {
      const bucket = sql<number>`cast(${t.ts} / ${bucketMs} as integer) * ${bucketMs}`;
      const rows = await db
        .select({
          t: bucket,
          pageviews: sumIf(sql`${t.kind} = 'pageview'`),
          requests: sumIf(sql`${t.kind} = 'request'`),
          bots: sumIf(sql`${t.bot} != 'human'`),
          attacks: sumIf(sql`${t.rules} != ''`),
        })
        .from(t)
        .where(inRange(siteId, from, to))
        .groupBy(bucket)
        .orderBy(bucket);
      return rows.map((r) => ({
        t: num(r.t),
        pageviews: num(r.pageviews),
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
      if (audience === "humans") conds.push(eq(t.bot, "human"));
      if (audience === "bots") conds.push(ne(t.bot, "human"));
      const n = sql<number>`sum(${t.count})`;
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
