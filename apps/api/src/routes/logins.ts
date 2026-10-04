import { Hono } from "hono";
import { and, desc, gte, inArray, lt, sql } from "drizzle-orm";
import { z } from "zod";
import { schema } from "@soc/db";
import { TRAFFIC_RANGE_IDS, TRAFFIC_RANGES } from "@soc/shared";
import type { AppEnv } from "../context.ts";
import { incidentDto } from "../lib/incidents.ts";
import { validate } from "../lib/validate.ts";
import { requireSite } from "../middleware/site.ts";

const RISKY_RULES = ["AUTH-004", "AUTH-005", "AUTH-006", "AUTH-007"];
const LOGIN_TYPES = ["auth.login.success", "auth.login.failure", "auth.mfa.failure"];

/** Login activity for one site (SPEC §10 "Logins"): needs an SDK or plugin. */
export const loginRoutes = new Hono<AppEnv>()
  .use("*", requireSite)
  .get(
    "/",
    validate("query", z.object({ range: z.enum(TRAFFIC_RANGE_IDS).default("7d") })),
    async (c) => {
      const { range } = c.req.valid("query");
      const r = TRAFFIC_RANGES[range];
      const to = Math.ceil(Date.now() / r.bucketMs) * r.bucketMs;
      const from = to - r.ms;
      const scope = await c.var.org.scope.forSite(c.var.site.id);
      const t = schema.securityEvents;
      const bucket = sql<number>`cast(${t.ts} / ${r.bucketMs} as integer) * ${r.bucketMs}`;
      const [counts, incidents] = await Promise.all([
        scope.groupCount(
          t,
          { t: bucket, type: t.type },
          {
            where: and(gte(t.ts, from), lt(t.ts, to), inArray(t.type, LOGIN_TYPES)),
            limit: 1000,
          },
        ),
        scope.select(schema.incidents, {
          where: gte(schema.incidents.lastSeen, from),
          orderBy: desc(schema.incidents.lastSeen),
          limit: 100,
        }),
      ]);
      const series = new Map<
        number,
        { t: number; success: number; failure: number; mfaFailure: number }
      >();
      for (let b = from; b < to; b += r.bucketMs)
        series.set(b, { t: b, success: 0, failure: 0, mfaFailure: 0 });
      for (const row of counts) {
        const p = series.get(Number(row.t));
        if (!p) continue;
        if (row.type === "auth.login.success") p.success += row.n;
        else if (row.type === "auth.login.failure") p.failure += row.n;
        else p.mfaFailure += row.n;
      }
      const points = [...series.values()];
      const sum = (k: "success" | "failure" | "mfaFailure") => points.reduce((n, p) => n + p[k], 0);
      return c.json({
        range,
        from,
        to,
        bucketMs: r.bucketMs,
        totals: { success: sum("success"), failure: sum("failure"), mfaFailure: sum("mfaFailure") },
        series: points,
        risky: incidents
          .filter((i) => i.techniques.some((x) => RISKY_RULES.includes(x)))
          .map((i) => incidentDto(i, c.var.site.domainDisplay)),
      });
    },
  );
