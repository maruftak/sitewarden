import { Hono } from "hono";
import { desc, eq, gte, lt } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import { scanGrade, TRAFFIC_RANGE_IDS, TRAFFIC_RANGES } from "@soc/shared";
import type { AppEnv } from "../context.ts";
import { audit } from "../lib/audit.ts";
import { availability, uptimeSeries } from "../lib/uptime.ts";
import { validate } from "../lib/validate.ts";
import { requireRole } from "../middleware/session.ts";
import { requireSite } from "../middleware/site.ts";
import { checkLimits } from "../rate-limiter.ts";

const rangeQuery = z.object({
  range: z.enum(TRAFFIC_RANGE_IDS as [string, ...string[]]).default("24h"),
});

/** Same key the jobs Worker reads (apps/jobs/src/jobs/scan.ts). */
const SCAN_REQUESTED_KEY = "scan:requested";
const SCAN_HISTORY = 12;
const DAY_MS = 86_400_000;

/** Uptime and performance for one site (SPEC §10). */
export const uptimeRoutes = new Hono<AppEnv>()
  .use("*", requireSite)
  .get("/", validate("query", rangeQuery), async (c) => {
    const { ms, bucketMs } =
      TRAFFIC_RANGES[c.req.valid("query").range as keyof typeof TRAFFIC_RANGES];
    const now = Date.now();
    const from = now - ms;
    const scope = await c.var.org.scope.forSite(c.var.site.id);
    const t = schema.uptimeChanges;
    const [state, changes, before, series] = await Promise.all([
      scope.first(schema.uptimeState),
      scope.select(t, { where: gte(t.ts, from), orderBy: desc(t.ts), limit: 200 }),
      scope.select(t, { where: lt(t.ts, from), orderBy: desc(t.ts), limit: 1 }),
      uptimeSeries(c, c.var.site.id, from, now, bucketMs),
    ]);
    return c.json({
      state: state
        ? {
            status: state.status,
            since: state.since,
            lastLatencyMs: state.lastLatencyMs,
            tlsExpiresAt: state.tlsExpiresAt,
          }
        : null,
      availability: availability(changes, before[0] ?? null, from, now),
      changes: changes.map((x) => ({
        ts: x.ts,
        status: x.status,
        latencyMs: x.latencyMs,
        reason: x.reason,
      })),
      series,
    });
  });

/** Security scan results, and "scan now" (SPEC §10). */
export const scanRoutes = new Hono<AppEnv>()
  .use("*", requireSite)
  .get("/", async (c) => {
    const scope = await c.var.org.scope.forSite(c.var.site.id);
    const rows = await scope.select(schema.scanResults, {
      orderBy: desc(schema.scanResults.ts),
      limit: SCAN_HISTORY,
    });
    const [latest] = rows;
    const requestedAt = c.var.site.scanRequestedAt;
    return c.json({
      latest: latest
        ? {
            ts: latest.ts,
            score: latest.score,
            grade: scanGrade(latest.score),
            findings: latest.findings,
          }
        : null,
      history: rows.map((r) => ({ ts: r.ts, score: r.score, grade: scanGrade(r.score) })),
      pending: requestedAt !== null && (!latest || requestedAt > latest.ts),
    });
  })
  .post("/", requireRole("analyst"), async (c) => {
    if (!c.var.site.verifiedAt) {
      return c.json(
        {
          error: "Confirm you own this website first: we only scan verified sites.",
          code: "unverified",
        },
        409,
      );
    }
    const limited = await checkLimits(c.env.RATE_LIMITER, [
      { key: `scan:${c.var.site.id}`, limit: 3, windowMs: DAY_MS },
    ]);
    if (!limited.ok) {
      return c.json(
        {
          error: "You can ask for 3 scans a day. The weekly scan runs on its own.",
          code: "rate_limited",
        },
        429,
      );
    }
    const now = Date.now();
    await c.var.org.scope.update(
      schema.sites,
      { scanRequestedAt: now },
      eq(schema.sites.id, c.var.site.id),
    );
    await c.env.INTEL.put(SCAN_REQUESTED_KEY, "1", { expirationTtl: DAY_MS / 1000 });
    await audit(c, "scan.request", c.var.site.id);
    return c.json({ requestedAt: now }, 202);
  });
