import { describe, expect, test, vi } from "vitest";
import { newId } from "@soc/shared";
import { AeQueryError, aeQuery, aeStore, sql } from "../src/lib/traffic/ae.ts";

const SITE = newId();
const DS = "soc_traffic";

describe("Analytics Engine SQL", () => {
  test("every query is pinned to the site index and the time window", () => {
    const q = sql.summary(DS, SITE, 1_700_000_000_000, 1_700_086_400_000);
    expect(q).toContain(`index1 = '${SITE}'`);
    expect(q).toContain("timestamp >= toDateTime(1700000000)");
    expect(q).toContain("timestamp < toDateTime(1700086400)");
    expect(q).toContain("sumIf(_sample_interval * double1, blob2 = 'pageview') AS views");
    expect(q).toContain(
      "sumIf(_sample_interval * double1, (blob2 = 'page' AND blob6 = 'human')) AS served",
    );
    expect(sql.visitors(DS, SITE, 0, 1000)).toContain("count(DISTINCT blob9)");
  });

  test("series buckets by whole minutes", () => {
    expect(sql.series(DS, SITE, 0, 3_600_000, 3_600_000)).toContain(
      "toStartOfInterval(timestamp, INTERVAL '60' MINUTE)",
    );
    expect(() => sql.series(DS, SITE, 0, 1, 1000)).toThrow(AeQueryError);
  });

  test("top-N uses fixed columns and audience filters", () => {
    const q = sql.top(DS, SITE, 0, 1000, "country", "humans", 10);
    expect(q).toContain("SELECT blob4 AS key");
    expect(q).toContain("blob4 != ''");
    expect(q).toContain("blob6 = 'human'");
    expect(q).toContain("LIMIT 10");
    expect(sql.top(DS, SITE, 0, 1000, "path", "bots", 5)).not.toContain("blob3 != ''");
    expect(sql.top(DS, SITE, 0, 1000, "path", "bots", 5)).toContain("blob6 != 'human'");
    // People's top pages are visits: a login or a stylesheet isn't one.
    expect(q).toContain("(blob2 = 'pageview' OR (blob2 = 'page' AND blob6 = 'human'))");
    expect(q).toContain("ORDER BY views DESC, served DESC, key ASC");
  });

  test.each([
    ["a non-UUIDv7 site id", () => sql.live(DS, "x' OR 1=1 --", 10)],
    ["a fractional limit", () => sql.live(DS, SITE, 1.5)],
    ["a negative time", () => sql.summary(DS, SITE, -5000, 0)],
  ])("rejects %s (no bind parameters, so nothing unvalidated is interpolated)", (_l, run) => {
    expect(run).toThrow(AeQueryError);
  });

  test("refuses an invalid dataset name", () => {
    expect(() => aeStore("drop table;", async () => [])).toThrow(AeQueryError);
  });
});

describe("Analytics Engine store", () => {
  test("maps rows and converts seconds to milliseconds", async () => {
    /** The day the snippet was added, in the seconds Analytics Engine answers with. */
    const DAY2 = 1_699_920_000;
    const answers: Record<string, Record<string, unknown>[]> = {
      summary: [
        { t: DAY2 - 86_400, views: 0, served: 30, requests: 2, bots: 1, attacks: 0 },
        { t: DAY2, views: "12", served: 90, requests: 3, bots: "4", attacks: 1 },
      ],
      visitors: [
        { t: DAY2 - 86_400, kind: "page", visitors: 20 },
        { t: DAY2, kind: "page", visitors: 60 },
        { t: DAY2, kind: "pageview", visitors: "7" },
      ],
      series: [{ t: 1_700_000_000, views: 5, served: 8, requests: 0, bots: 1, attacks: 0 }],
      key: [{ key: "GB", n: "9" }],
      live: [{ ts: 1_700_000_100, source: "snippet", kind: "pageview", path: "/", status: 0 }],
      max: [{ source: "edge", ts: 1_700_000_200 }],
    };
    const query = vi.fn(async (q: string) => {
      if (q.includes("AS key, sumIf")) return answers.people ?? [];
      if (q.includes("AS visitors")) return answers.visitors ?? [];
      if (q.includes("'1440' MINUTE")) return answers.summary ?? [];
      if (q.includes("GROUP BY t")) return answers.series ?? [];
      if (q.includes("AS key")) return answers.key ?? [];
      if (q.includes("max(timestamp)")) return answers.max ?? [];
      return answers.live ?? [];
    });
    const store = aeStore(DS, query);
    expect(await store.summary(SITE, 0, 1000)).toEqual({
      // Pages served on the day before the snippet, its own views from then on.
      pageviews: 30 + 12,
      visitors: 20 + 7,
      requests: 5,
      botRequests: 5,
      attacks: 1,
    });
    expect((await store.series(SITE, 0, 3_600_000, 3_600_000))[0]).toMatchObject({
      t: 1_700_000_000_000,
      pageviews: 5,
    });
    expect(await store.top(SITE, 0, 1000, "country", "all", 5)).toEqual([{ key: "GB", n: 9 }]);
    expect((await store.live(SITE, 10))[0]).toMatchObject({
      ts: 1_700_000_100_000,
      path: "/",
      rules: "",
    });
    expect(await store.lastSeen(SITE)).toEqual([{ source: "edge", ts: 1_700_000_200_000 }]);

    // The snippet's views win over pages served, so nothing is counted twice…
    answers.people = [
      { key: "/menu", views: "8", served: 30 },
      { key: "/", views: 4, served: 0 },
      { key: "/cached-nowhere", views: 0, served: 50 },
    ];
    expect(await store.top(SITE, 0, 1000, "path", "humans", 5)).toEqual([
      { key: "/menu", n: 8 },
      { key: "/", n: 4 },
    ]);
    // …and without the snippet, pages served are the page views.
    answers.summary = [{ t: DAY2, views: 0, served: 90, requests: 95, bots: 4, attacks: 1 }];
    answers.series = [{ t: 1_700_000_000, views: 0, served: 8 }];
    answers.people = [{ key: "/menu", views: 0, served: 30 }];
    expect(await store.summary(SITE, 0, 1000)).toMatchObject({ pageviews: 90, visitors: 20 + 60 });
    expect((await store.series(SITE, 0, 3_600_000, 3_600_000))[0]?.pageviews).toBe(8);
    expect(await store.top(SITE, 0, 1000, "path", "humans", 5)).toEqual([{ key: "/menu", n: 30 }]);

    answers.max = [{ ts: 0 }];
    expect(await store.lastSeen(SITE)).toEqual([]);
  });

  test("aeQuery: bearer token, FORMAT JSON, cached responses", async () => {
    const fetchFn = vi.fn(async () => Response.json({ data: [{ n: 1 }] }));
    const cache = await caches.open("ae-test");
    const query = aeQuery({
      accountId: "acct",
      apiToken: "tok",
      dataset: DS,
      fetch: fetchFn as unknown as typeof fetch,
      cache,
    });
    expect(await query("SELECT 1 AS n", 60)).toEqual([{ n: 1 }]);
    expect(await query("SELECT 1 AS n", 60)).toEqual([{ n: 1 }]);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    const [url, init] = fetchFn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://api.cloudflare.com/client/v4/accounts/acct/analytics_engine/sql");
    expect(new Headers(init.headers).get("authorization")).toBe("Bearer tok");
    expect(init.body).toBe("SELECT 1 AS n FORMAT JSON");
  });

  test("aeQuery: errors and odd bodies", async () => {
    const fail = aeQuery({
      accountId: "a",
      apiToken: "t",
      dataset: DS,
      fetch: (async () => new Response("no", { status: 401 })) as unknown as typeof fetch,
    });
    await expect(fail("SELECT 1", 1)).rejects.toThrow("(401)");
    const odd = aeQuery({
      accountId: "a",
      apiToken: "t",
      dataset: DS,
      fetch: (async () => Response.json({ errors: [] })) as unknown as typeof fetch,
    });
    expect(await odd("SELECT 2", 1)).toEqual([]);
  });
});
