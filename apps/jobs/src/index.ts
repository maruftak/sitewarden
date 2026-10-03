import { Hono } from "hono";
import { securityHeaders } from "@soc/shared";
import { reverifySites } from "./jobs/reverify.ts";

export interface Env {
  DB: D1Database;
  /** Local/test only; production uses Cloudflare's resolver. */
  DOH_URL?: string;
}

/**
 * Cron Worker (SPEC §4): uptime, rollups, retention, digests, scans.
 */
const app = new Hono<{ Bindings: Env }>();

app.use("*", async (c, next) => {
  await next();
  for (const [k, v] of Object.entries(securityHeaders("api"))) c.res.headers.set(k, v);
});

app.get("/health", (c) => c.json({ ok: true }));
app.notFound((c) => c.json({ error: "Not found" }, 404));

export type JobHandler = (env: Env, controller: ScheduledController) => Promise<unknown>;

/** cron expression (must match wrangler.jsonc triggers) -> job. */
export const JOBS: Readonly<Record<string, JobHandler>> = {
  "23 * * * *": (env, controller) => reverifySites(env, controller.scheduledTime),
};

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
