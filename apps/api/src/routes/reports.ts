import { Hono } from "hono";
import { and, gte, lt, sql } from "drizzle-orm";
import { z } from "zod";
import { MAX_GROUPS, schema } from "@soc/db";
import { toCsv } from "@soc/shared";
import type { AppEnv } from "../context.ts";
import { validate } from "../lib/validate.ts";

const DAY_MS = 86_400_000;
/** Rollups are kept 13 months (SPEC §4). */
const MAX_DAYS = 400;
const day = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/)
  .refine((d) => Number.isFinite(Date.parse(`${d}T00:00:00Z`)), "Invalid date");
const reportQuery = z
  .object({
    from: day.optional(),
    to: day.optional(),
    format: z.enum(["json", "csv"]).default("json"),
  })
  .strict();

const iso = (ms: number) => new Date(ms).toISOString().slice(0, 10);

/**
 * Reports (SPEC §10): daily traffic, bots and attacks per site from the
 * hourly rollups, plus incidents by severity. Any range up to 13 months;
 * CSV for spreadsheets (formula-safe).
 */
export const reportRoutes = new Hono<AppEnv>().get(
  "/",
  validate("query", reportQuery),
  async (c) => {
    const q = c.req.valid("query");
    const today = Date.now() - (Date.now() % DAY_MS);
    const to = (q.to ? Date.parse(`${q.to}T00:00:00Z`) : today) + DAY_MS;
    const from = q.from ? Date.parse(`${q.from}T00:00:00Z`) : to - 30 * DAY_MS;
    if (from >= to || to - from > MAX_DAYS * DAY_MS) {
      return c.json(
        { error: `Choose a range of 1 to ${MAX_DAYS} days`, code: "invalid_range" },
        400,
      );
    }
    const scope = c.var.org.scope;
    const r = schema.rollupsHourly;
    const i = schema.incidents;
    const [days, incidents, sites] = await Promise.all([
      scope.groupSum(
        r,
        // A bound number arrives as a float, so cast: whole days only.
        { siteId: r.siteId, day: sql<number>`cast(${r.hour} / ${DAY_MS} as integer) * ${DAY_MS}` },
        {
          pageviews: r.pageviews,
          visitors: r.visitors,
          botRequests: r.botRequests,
          attackEvents: r.attackEvents,
        },
        { where: and(gte(r.hour, from), lt(r.hour, to)), limit: MAX_GROUPS },
      ),
      scope.groupCount(
        i,
        { siteId: i.siteId, severity: i.severity },
        { where: and(gte(i.firstSeen, from), lt(i.firstSeen, to)) },
      ),
      scope.select(schema.sites, { limit: 1000 }),
    ]);
    // Never a report with days quietly missing.
    if (days.length >= MAX_GROUPS) {
      return c.json(
        { error: "That's too much for one report. Choose a shorter range.", code: "too_large" },
        400,
      );
    }
    const domain = new Map(sites.map((s) => [s.id, s.domainDisplay]));
    const rows = days
      .map((d) => ({
        day: iso(Number(d.day)),
        siteId: String(d.siteId),
        domain: domain.get(String(d.siteId)) ?? "",
        pageviews: d.pageviews,
        visitors: d.visitors,
        botRequests: d.botRequests,
        attackEvents: d.attackEvents,
      }))
      .sort((a, b) => a.day.localeCompare(b.day) || a.domain.localeCompare(b.domain));
    if (q.format === "csv") {
      c.header(
        "content-disposition",
        `attachment; filename="report-${iso(from)}-to-${iso(to - DAY_MS)}.csv"`,
      );
      c.header("cache-control", "no-store");
      return c.body(
        toCsv(
          ["date", "site", "page_views", "visitors", "bot_requests", "attack_attempts"],
          rows.map((x) => [
            x.day,
            x.domain,
            x.pageviews,
            x.visitors,
            x.botRequests,
            x.attackEvents,
          ]),
        ),
        200,
        { "content-type": "text/csv; charset=utf-8" },
      );
    }
    return c.json({
      from: iso(from),
      to: iso(to - DAY_MS),
      days: rows,
      incidents: incidents.map((x) => ({
        siteId: String(x.siteId),
        severity: String(x.severity),
        n: x.n,
      })),
      sites: sites.map((s) => ({ id: s.id, domain: s.domainDisplay })),
    });
  },
);
