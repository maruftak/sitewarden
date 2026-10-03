import { expect, test } from "vitest";
import { auditLabel, formatTime } from "./format.ts";

test("formats in the site's timezone with UTC alongside", () => {
  const t = formatTime(Date.UTC(2026, 9, 3, 12, 0), "Europe/Istanbul");
  expect(t.text).toContain("15:00");
  expect(t.utc).toContain("12:00");
  expect(t.utc).toContain("UTC");
});

test("audit actions read as plain English, unknown ones pass through", () => {
  expect(auditLabel("site.secret.rotate")).toBe("Replaced a site's secret key");
  expect(auditLabel("future.action")).toBe("future.action");
});
