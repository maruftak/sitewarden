import { describe, expect, test } from "vitest";
import { robotsTxt } from "../routes/site-bots.tsx";
import { botLabel, countryName, flag, formatCount, formatPercent, timeAgo } from "./format.ts";
import { fillSeries } from "./traffic.ts";

const HOUR = 3_600_000;

test("fillSeries zero-fills every bucket and keeps real points", () => {
  const out = fillSeries(
    [{ t: HOUR, pageviews: 3, requests: 0, bots: 1, attacks: 0 }],
    0,
    3 * HOUR,
    HOUR,
  );
  expect(out.map((p) => [p.t, p.pageviews])).toEqual([
    [0, 0],
    [HOUR, 3],
    [2 * HOUR, 0],
  ]);
});

describe("formatting", () => {
  test("counts and percentages", () => {
    expect(formatCount(1234)).toBe("1,234");
    // ICU builds differ in the suffix's case ("12.3K" on macOS, "12.3k" on Linux).
    expect(formatCount(12_345)).toMatch(/^12\.3k$/i);
    expect(formatPercent(1, 3)).toBe("33%");
    expect(formatPercent(1, 1000)).toBe("<1%");
    expect(formatPercent(0, 0)).toBe("0%");
  });

  test("countries and flags", () => {
    expect(countryName("GB")).toBe("United Kingdom");
    expect(countryName("")).toBe("Unknown");
    expect(countryName("XX1")).toBe("XX1");
    expect(flag("GB")).toBe("🇬🇧");
    expect(flag("")).toBe("");
  });

  test("bot labels and relative time", () => {
    expect(botLabel("ai_crawler")).toBe("AI crawlers");
    expect(botLabel("something_new")).toBe("something_new");
    const now = 10_000_000;
    expect(timeAgo(now - 2_000, now)).toBe("just now");
    expect(timeAgo(now - 30_000, now)).toBe("30 seconds ago");
    expect(timeAgo(now - 60_000, now)).toBe("1 minute ago");
    expect(timeAgo(now - 3 * HOUR, now)).toBe("3 hours ago");
    expect(timeAgo(now - 72 * HOUR, now)).toBe("3 days ago");
  });
});

test("robots.txt generator", () => {
  expect(robotsTxt([])).toBe("User-agent: *\nAllow: /\n");
  expect(robotsTxt(["GPTBot", "CCBot"])).toBe(
    "User-agent: GPTBot\nDisallow: /\n\nUser-agent: CCBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n",
  );
});
