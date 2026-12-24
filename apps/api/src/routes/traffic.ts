import { Hono } from "hono";
import { z } from "zod";
import {
  latest,
  TRAFFIC_DIMENSIONS,
  TRAFFIC_RANGE_IDS,
  TRAFFIC_RANGES,
  type TrafficStore,
} from "@soc/shared";
import type { AppContext, AppEnv } from "../context.ts";
import { AeQueryError, trafficStoreFor } from "../lib/traffic/index.ts";
import { validate } from "../lib/validate.ts";
import { requireSite } from "../middleware/site.ts";

const rangeQuery = z.object({ range: z.enum(TRAFFIC_RANGE_IDS).default("24h") });
const breakdownQuery = rangeQuery.extend({
  dim: z.enum(TRAFFIC_DIMENSIONS),
  audience: z.enum(["all", "humans", "bots"]).default("all"),
  limit: z.coerce.number().int().min(1).max(50).default(10),
});
const liveQuery = z.object({ limit: z.coerce.number().int().min(1).max(100).default(100) });

function window(range: keyof typeof TRAFFIC_RANGES, now = Date.now()) {
  const r = TRAFFIC_RANGES[range];
  // Align to the bucket so repeated loads hit the same cached query.
  const to = Math.ceil(now / r.bucketMs) * r.bucketMs;
  return { from: to - r.ms, to, bucketMs: r.bucketMs };
}

async function withStore<T>(
  c: AppContext,
  run: (store: TrafficStore) => Promise<T>,
): Promise<Response> {
  const store = trafficStoreFor(c);
  if (!store) {
    return c.json(
      { error: "Traffic analytics isn't configured yet", code: "analytics_unavailable" },
      503,
    );
  }
  try {
    return c.json(await run(store));
  } catch (err) {
    if (err instanceof AeQueryError) {
      console.error("analytics query failed", err.message);
      return c.json(
        { error: "Traffic data is temporarily unavailable", code: "analytics_error" },
        503,
      );
    }
    throw err;
  }
}

/** Traffic for one site (SPEC §10). Any member may read; the site must be in their org. */
export const trafficRoutes = new Hono<AppEnv>()
  .use("*", requireSite)
  .get("/overview", validate("query", rangeQuery), (c) =>
    withStore(c, async (store) => {
      const { range } = c.req.valid("query");
      const { from, to, bucketMs } = window(range);
      const id = c.var.site.id;
      const [summary, series, seen] = await Promise.all([
        store.summary(id, from, to),
        store.series(id, from, to, bucketMs),
        store.lastSeen(id),
      ]);
      return { range, from, to, bucketMs, summary, series, lastEventAt: latest(seen) };
    }),
  )
  .get("/breakdown", validate("query", breakdownQuery), (c) =>
    withStore(c, async (store) => {
      const { range, dim, audience, limit } = c.req.valid("query");
      const { from, to } = window(range);
      return { rows: await store.top(c.var.site.id, from, to, dim, audience, limit) };
    }),
  )
  .get("/live", validate("query", liveQuery), (c) =>
    withStore(c, async (store) => ({
      rows: await store.live(c.var.site.id, c.req.valid("query").limit),
    })),
  )
  .get("/status", (c) =>
    withStore(c, async (store) => {
      const sources = await store.lastSeen(c.var.site.id);
      return { lastEventAt: latest(sources), sources };
    }),
  );
