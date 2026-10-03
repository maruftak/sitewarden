import { expect, test } from "vitest";
import { BUDGET_TARGET_RATIO } from "../packages/shared/src/limits.ts";
import { DEFAULT_SCENARIO, NAIVE_SCENARIO, simulate } from "./budget-sim.ts";

test.each(simulate(DEFAULT_SCENARIO))("planned design: $name under target", (m) => {
  expect(m.ratio).toBeLessThan(BUDGET_TARGET_RATIO);
});

test("naive design breaks the free tier, so the mitigations are load-bearing", () => {
  const over = simulate(NAIVE_SCENARIO).filter((m) => m.ratio >= 1);
  expect(over.map((m) => m.name)).toEqual(
    expect.arrayContaining(["Worker requests/day", "Analytics Engine points/day"]),
  );
});

test("per-site quota caps stored events", () => {
  const flood = { ...DEFAULT_SCENARIO, securityEventsPerServerSite: 1_000_000 };
  const capped = {
    ...DEFAULT_SCENARIO,
    securityEventsPerServerSite: DEFAULT_SCENARIO.perSiteEventQuota,
  };
  const d1 = (s: typeof DEFAULT_SCENARIO) =>
    simulate(s).find((m) => m.name.startsWith("D1"))?.projected;
  expect(d1(flood)).toBeDefined();
  expect(d1(flood)).toBe(d1(capped));
});
