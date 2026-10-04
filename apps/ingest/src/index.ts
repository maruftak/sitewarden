import { Hono, type ErrorHandler } from "hono";
import { securityHeaders } from "@soc/shared";
import type { IngestEnv } from "./context.ts";
import { blocklistRoutes } from "./routes/blocklist.ts";
import { collectRoutes } from "./routes/collect.ts";
import { eventRoutes } from "./routes/events.ts";

export { BudgetGuard } from "./monitor/budget-guard.ts";
export { SiteMonitor } from "./monitor/site-monitor.ts";

/** Served at in.{{DOMAIN}} (SPEC §8). Bodies are attacker-controlled: never logged. */
const app = new Hono<IngestEnv>();

app.use("*", async (c, next) => {
  await next();
  for (const [k, v] of Object.entries(securityHeaders("ingest"))) c.res.headers.set(k, v);
});

app.get("/health", (c) => c.json({ ok: true }));
app.route("/v1/collect", collectRoutes);
app.route("/v1/events", eventRoutes);
app.route("/v1/blocklist", blocklistRoutes);

app.notFound((c) => c.json({ error: "Not found" }, 404));

/** Never echoes request data: it is attacker-controlled (SPEC §12). */
export const onError: ErrorHandler = (err, c) => {
  console.error("ingest error", err.name);
  return c.json({ error: "Something went wrong" }, 500);
};

app.onError(onError);

export default app;
