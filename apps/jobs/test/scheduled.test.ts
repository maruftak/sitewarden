import {
  createExecutionContext,
  createScheduledController,
  env,
  waitOnExecutionContext,
} from "cloudflare:test";
import { expect, test, vi } from "vitest";
import worker from "../src/index.ts";
import * as reverify from "../src/jobs/reverify.ts";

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
