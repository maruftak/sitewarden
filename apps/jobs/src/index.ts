import { Hono } from "hono";
import { securityHeaders } from "@soc/shared";
import type { Env } from "./env.ts";
import { checkCertificate } from "./jobs/certificates.ts";
import { operatorWarnings, refreshTor } from "./jobs/daily.ts";
import { sendDigests } from "./jobs/digest.ts";
import { sendWeeklyReports } from "./jobs/report.ts";
import { runRetention } from "./jobs/retention.ts";
import { reverifySites } from "./jobs/reverify.ts";
import { rollupHour } from "./jobs/rollups.ts";
import { scanRequested, scanWeekly } from "./jobs/scan.ts";
import { checkSilence, SILENCE_MINUTE } from "./jobs/silence.ts";
import { checkUptime, refreshSiteList } from "./jobs/uptime.ts";

export type { Env } from "./env.ts";

/**
 * Cron Worker (SPEC §4): uptime, certificates, scans, rollups, retention,
 * digests and reports. Free-plan invocations get 10 ms of CPU, 50
 * subrequests and 50 D1 queries, so the work is spread over four triggers
 * and each job takes a bounded batch.
 */
const app = new Hono<{ Bindings: Env }>();

app.use("*", async (c, next) => {
  await next();
  for (const [k, v] of Object.entries(securityHeaders("api"))) c.res.headers.set(k, v);
});

app.get("/health", (c) => c.json({ ok: true }));
app.notFound((c) => c.json({ error: "Not found" }, 404));

/** Runs jobs in order; one failing never stops the next. Logs names only. */
async function run(jobs: Record<string, () => Promise<unknown>>): Promise<void> {
  for (const [name, job] of Object.entries(jobs)) {
    try {
      await job();
    } catch (err) {
      console.error("job failed", name, err instanceof Error ? err.name : "unknown");
    }
  }
}

export type JobHandler = (env: Env, controller: ScheduledController) => Promise<unknown>;

/** cron expression (must match wrangler.jsonc triggers) -> job. */
export const JOBS: Readonly<Record<string, JobHandler>> = {
  "* * * * *": (env, { scheduledTime: now }) =>
    run({
      uptime: () => checkUptime(env, now),
      certificate: () => checkCertificate(env, now),
      requestedScan: () => scanRequested(env, now),
      ...(new Date(now).getUTCMinutes() === SILENCE_MINUTE
        ? { silence: () => checkSilence(env, now) }
        : {}),
    }),
  "23 * * * *": (env, { scheduledTime: now }) =>
    run({
      reverify: () => reverifySites(env, now),
      siteList: () => refreshSiteList(env),
      rollups: () => rollupHour(env, now),
    }),
  "41 * * * *": (env, { scheduledTime: now }) =>
    run({
      retention: () => runRetention(env, now),
      weeklyScan: () => scanWeekly(env, now),
    }),
  "7 * * * *": (env, { scheduledTime: now }) => {
    const daily = new Date(now).getUTCHours() === 6;
    return run({
      digests: () => sendDigests(env, now),
      reports: () => sendWeeklyReports(env, now),
      ...(daily ? { tor: () => refreshTor(env), operator: () => operatorWarnings(env, now) } : {}),
    });
  },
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
