import { env } from "cloudflare:test";
import { expect, test } from "vitest";
import { latest, newId, type TrafficFields } from "@soc/shared";
import { createDb } from "../src/index.ts";

const base: TrafficFields = {
  source: "snippet",
  kind: "pageview",
  path: "/",
  country: "GB",
  asn: "2856",
  bot: "human",
  device: "desktop",
  statusClass: "",
  visitor: "v1",
  referrer: "",
  method: "GET",
  botName: "",
  rules: "",
  count: 1,
  durationMs: 0,
  bytes: 0,
  status: 0,
};

const HOUR = 3_600_000;

test("dev traffic store answers the TrafficStore contract for one site only", async () => {
  const store = createDb(env).devTraffic;
  const site = newId();
  const other = newId();
  const t0 = 10 * HOUR;
  await store.insert(site, t0, base);
  await store.insert(site, t0 + 1, {
    ...base,
    path: "/menu",
    visitor: "v1",
    referrer: "news.example",
  });
  await store.insert(site, t0 + 2, { ...base, visitor: "v2", country: "TR" });
  await store.insert(site, t0 + HOUR, {
    ...base,
    source: "sdk",
    kind: "request",
    bot: "scanner",
    botName: "sqlmap",
    visitor: "",
    rules: "WEB-001",
    count: 5,
    status: 403,
  });
  await store.insert(other, t0, { ...base, count: 100 });

  expect(await store.summary(site, 0, 100 * HOUR)).toEqual({
    pageviews: 3,
    visitors: 2,
    requests: 5,
    botRequests: 5,
    attacks: 5,
  });
  expect(await store.series(site, 0, 100 * HOUR, HOUR)).toEqual([
    { t: t0, pageviews: 3, requests: 0, bots: 0, attacks: 0 },
    { t: t0 + HOUR, pageviews: 0, requests: 5, bots: 5, attacks: 5 },
  ]);
  expect(await store.top(site, 0, 100 * HOUR, "country", "all", 10)).toEqual([
    { key: "GB", n: 7 },
    { key: "TR", n: 1 },
  ]);
  expect(await store.top(site, 0, 100 * HOUR, "country", "humans", 10)).toEqual([
    { key: "GB", n: 2 },
    { key: "TR", n: 1 },
  ]);
  expect(await store.top(site, 0, 100 * HOUR, "botName", "bots", 10)).toEqual([
    { key: "sqlmap", n: 5 },
  ]);
  expect(await store.top(site, 0, 100 * HOUR, "referrer", "all", 10)).toEqual([
    { key: "news.example", n: 1 },
  ]);
  const live = await store.live(site, 2);
  expect(live.map((r) => [r.kind, r.status, r.rules])).toEqual([
    ["request", 403, "WEB-001"],
    ["pageview", 0, ""],
  ]);
  expect(latest(await store.lastSeen(site))).toBe(t0 + HOUR);
  expect(latest(await store.lastSeen(newId()))).toBeNull();
  expect((await store.summary(site, t0 + 2 * HOUR, 100 * HOUR)).pageviews).toBe(0);
});

test("a site without the snippet counts the pages its server sent to people", async () => {
  const store = createDb(env).devTraffic;
  const site = newId();
  const t0 = 10 * HOUR;
  const served = { ...base, source: "wordpress", kind: "page", status: 200 };
  await store.insert(site, t0, served);
  await store.insert(site, t0 + 1, { ...served, path: "/menu", visitor: "v2", count: 3 });
  // None of these is someone reading a page.
  await store.insert(site, t0 + 2, { ...served, bot: "search_engine", visitor: "v3" });
  await store.insert(site, t0 + 3, { ...served, kind: "request", path: "/app.css", visitor: "" });
  await store.insert(site, t0 + 4, { ...served, kind: "auth.login.failure", path: "/login" });

  expect(await store.summary(site, 0, 100 * HOUR)).toEqual({
    pageviews: 4,
    visitors: 2,
    requests: 6,
    botRequests: 1,
    attacks: 0,
  });
  expect((await store.series(site, 0, 100 * HOUR, HOUR))[0]?.pageviews).toBe(4);
  expect(await store.top(site, 0, 100 * HOUR, "path", "humans", 10)).toEqual([
    { key: "/menu", n: 3 },
    { key: "/", n: 1 },
  ]);

  // Once the snippet runs too, the same visits aren't counted twice, and the
  // days before it keep their numbers.
  const later = t0 + 24 * HOUR;
  await store.insert(site, later, { ...served, path: "/menu", visitor: "v8", count: 5 });
  await store.insert(site, later + 5, { ...base, path: "/menu", visitor: "v9" });
  await store.insert(site, later + 2 * HOUR, { ...served, visitor: "v8" });
  expect(await store.summary(site, 0, 100 * HOUR)).toMatchObject({ pageviews: 5, visitors: 3 });
  expect((await store.series(site, 0, 100 * HOUR, HOUR)).map((p) => p.pageviews)).toEqual([
    4, 1, 0,
  ]);
  expect(await store.top(site, 0, 100 * HOUR, "path", "humans", 10)).toEqual([
    { key: "/menu", n: 1 },
  ]);
});
