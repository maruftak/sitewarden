import { Hono } from "hono";
import { securityHeaders } from "@soc/shared";

export interface Env {
  DB: D1Database;
}

/**
 * Cron Worker (SPEC §4): uptime, rollups, retention, digests, scans.
 * Jobs and cron triggers are added from M1 onward.
 */
const app = new Hono<{ Bindings: Env }>();

app.use("*", async (c, next) => {
  await next();
  for (const [k, v] of Object.entries(securityHeaders("api"))) c.res.headers.set(k, v);
});

app.get("/health", (c) => c.json({ ok: true }));
app.notFound((c) => c.json({ error: "Not found" }, 404));

export type JobHandler = (env: Env, controller: ScheduledController) => Promise<void>;

/** cron expression -> job. Empty until M1. */
export const JOBS: Readonly<Record<string, JobHandler>> = {};

export default {
  fetch: app.fetch,
  async scheduled(controller, env, ctx) {
    const job = JOBS[controller.cron];
    if (!job) {
      console.warn("no job for cron", controller.cron);
      return;
    }
    ctx.waitUntil(job(env, controller));
  },
} satisfies ExportedHandler<Env>;
