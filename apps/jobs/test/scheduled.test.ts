import {
  createExecutionContext,
  createScheduledController,
  env,
  waitOnExecutionContext,
} from "cloudflare:test";
import { describe, expect, test, vi } from "vitest";
import worker from "../src/index.ts";
import * as certificates from "../src/jobs/certificates.ts";
import * as daily from "../src/jobs/daily.ts";
import * as digest from "../src/jobs/digest.ts";
import * as report from "../src/jobs/report.ts";
import * as retention from "../src/jobs/retention.ts";
import * as reverify from "../src/jobs/reverify.ts";
import * as rollups from "../src/jobs/rollups.ts";
import * as scan from "../src/jobs/scan.ts";
import * as uptime from "../src/jobs/uptime.ts";

test("the hourly cron runs re-verification with the scheduled time", async () => {
  const spy = vi
    .spyOn(reverify, "reverifySites")
    .mockResolvedValue({ checked: 0, passed: 0, lost: 0, deferred: 0 });
  const controller = createScheduledController({
    cron: "23 * * * *",
    scheduledTime: 1_700_000_000_000,
  });
  const ctx = createExecutionContext();
  await worker.scheduled(controller, env, ctx);
  await waitOnExecutionContext(ctx);
  expect(spy).toHaveBeenCalledWith(env, 1_700_000_000_000);
  spy.mockRestore();
});

test("an unknown cron is logged and ignored", async () => {
  const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
  const ctx = createExecutionContext();
  await worker.scheduled(createScheduledController({ cron: "0 0 * * *" }), env, ctx);
  await waitOnExecutionContext(ctx);
  expect(warn).toHaveBeenCalledWith("no job for cron", "0 0 * * *");
  warn.mockRestore();
});

describe("every trigger runs its jobs, and one failing job never stops the next", () => {
  test.each([
    ["* * * * *", ["checkUptime", "checkCertificate", "scanRequested"]],
    ["23 * * * *", ["reverifySites", "refreshSiteList", "rollupHour"]],
    ["41 * * * *", ["runRetention", "scanWeekly"]],
  ] as const)("%s", async (cron, names) => {
    const mods = {
      checkUptime: uptime,
      refreshSiteList: uptime,
      checkCertificate: certificates,
      scanRequested: scan,
      scanWeekly: scan,
      reverifySites: reverify,
      rollupHour: rollups,
      runRetention: retention,
    } as const;
    const spies = names.map((n, i) =>
      vi
        .spyOn(mods[n] as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>, n)
        .mockImplementation(async () => {
          if (i === 0) throw new Error("boom");
          return null;
        }),
    );
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const ctx = createExecutionContext();
    await worker.scheduled(createScheduledController({ cron, scheduledTime: 1_000 }), env, ctx);
    await waitOnExecutionContext(ctx);
    for (const s of spies) expect(s).toHaveBeenCalledTimes(1);
    expect(error).toHaveBeenCalledWith("job failed", expect.any(String), "Error");
    vi.restoreAllMocks();
  });

  test("the 07 trigger adds the daily work at 06:00 UTC only", async () => {
    const d = vi.spyOn(digest, "sendDigests").mockResolvedValue({ orgs: 0, sent: 0 });
    const r = vi.spyOn(report, "sendWeeklyReports").mockResolvedValue(0);
    const t = vi.spyOn(daily, "refreshTor").mockResolvedValue(0);
    const o = vi.spyOn(daily, "operatorWarnings").mockResolvedValue([]);
    for (const hour of [5, 6]) {
      const ctx = createExecutionContext();
      await worker.scheduled(
        createScheduledController({
          cron: "7 * * * *",
          scheduledTime: Date.UTC(2026, 9, 5, hour, 7),
        }),
        env,
        ctx,
      );
      await waitOnExecutionContext(ctx);
    }
    expect(d).toHaveBeenCalledTimes(2);
    expect(r).toHaveBeenCalledTimes(2);
    expect(t).toHaveBeenCalledTimes(1);
    expect(o).toHaveBeenCalledTimes(1);
    vi.restoreAllMocks();
  });
});
