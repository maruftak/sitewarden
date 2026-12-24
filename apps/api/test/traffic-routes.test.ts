import { createExecutionContext, env, waitOnExecutionContext } from "cloudflare:test";
import { describe, expect, test, vi } from "vitest";
import { createDb } from "@soc/db";
import type { TrafficFields } from "@soc/shared";
import app from "../src/index.ts";
import { call, ORIGIN, owner, sql, type Jar } from "./harness.ts";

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

async function siteWithTraffic() {
  const o = await owner("Traffic Co");
  const res = await call(`/api/orgs/${o.orgId}/sites`, {
    jar: o.jar,
    csrf: o.csrf,
    body: { domain: `traffic-${Date.now()}.example.com` },
  });
  const { site } = (await res.json()) as { site: { id: string } };
  await sql("UPDATE sites SET verified_at = ? WHERE id = ?", Date.now(), site.id);
  return { ...o, siteId: site.id, base: `/api/orgs/${o.orgId}/sites/${site.id}/traffic` };
}

describe("traffic routes (local dev store)", () => {
  test("a new site has no traffic and says so", async () => {
    const s = await siteWithTraffic();
    expect(await (await call(`${s.base}/status`, { jar: s.jar })).json()).toEqual({
      lastEventAt: null,
      sources: [],
    });
    const overview = (await (await call(`${s.base}/overview`, { jar: s.jar })).json()) as {
      summary: { pageviews: number };
      series: unknown[];
    };
    expect(overview.summary.pageviews).toBe(0);
    expect(overview.series).toEqual([]);
  });

  test("overview, breakdowns and live feed for the site's own data", async () => {
    const s = await siteWithTraffic();
    const store = createDb(env).devTraffic;
    const now = Date.now();
    await store.insert(s.siteId, now - 60_000, base);
    await store.insert(s.siteId, now - 30_000, {
      ...base,
      visitor: "v2",
      country: "TR",
      path: "/menu",
    });
    await store.insert(s.siteId, now - 10_000, {
      ...base,
      source: "sdk",
      kind: "request",
      bot: "ai_crawler",
      botName: "GPTBot",
      visitor: "",
    });

    const overview = (await (
      await call(`${s.base}/overview?range=24h`, { jar: s.jar })
    ).json()) as {
      range: string;
      summary: Record<string, number>;
      series: { pageviews: number }[];
      lastEventAt: number;
    };
    expect(overview.range).toBe("24h");
    expect(overview.summary).toEqual({
      pageviews: 2,
      visitors: 2,
      requests: 1,
      botRequests: 1,
      attacks: 0,
    });
    expect(overview.series.reduce((n, p) => n + p.pageviews, 0)).toBe(2);
    expect(overview.lastEventAt).toBe(now - 10_000);
    const status = (await (await call(`${s.base}/status`, { jar: s.jar })).json()) as {
      lastEventAt: number;
      sources: { source: string; ts: number }[];
    };
    expect(status.lastEventAt).toBe(now - 10_000);
    expect(status.sources).toHaveLength(2);
    expect(status.sources).toContainEqual({ source: "sdk", ts: now - 10_000 });
    expect(status.sources).toContainEqual({ source: "snippet", ts: now - 30_000 });

    const countries = (await (
      await call(`${s.base}/breakdown?dim=country&audience=humans`, { jar: s.jar })
    ).json()) as { rows: { key: string; n: number }[] };
    expect(countries.rows).toEqual([
      { key: "GB", n: 1 },
      { key: "TR", n: 1 },
    ]);
    const bots = (await (
      await call(`${s.base}/breakdown?dim=botName&audience=bots`, { jar: s.jar })
    ).json()) as {
      rows: unknown[];
    };
    expect(bots.rows).toEqual([{ key: "GPTBot", n: 1 }]);

    const live = (await (await call(`${s.base}/live?limit=2`, { jar: s.jar })).json()) as {
      rows: { kind: string }[];
    };
    expect(live.rows.map((r) => r.kind)).toEqual(["request", "pageview"]);
  });

  test("validates the query", async () => {
    const s = await siteWithTraffic();
    for (const q of [
      "overview?range=1y",
      "breakdown?dim=password",
      "breakdown?dim=path&limit=500",
      "live?limit=0",
    ]) {
      expect((await call(`${s.base}/${q}`, { jar: s.jar })).status).toBe(400);
    }
    expect(
      (await call(`/api/orgs/${s.orgId}/sites/not-an-id/traffic/status`, { jar: s.jar })).status,
    ).toBe(404);
  });

  test("anonymous callers are refused", async () => {
    const s = await siteWithTraffic();
    expect((await call(`${s.base}/status`)).status).toBe(401);
  });
});

async function callWithEnv(path: string, jar: Jar, overrides: Record<string, unknown>) {
  const ctx = createExecutionContext();
  const res = await app.fetch(
    new Request(`${ORIGIN}${path}`, {
      headers: { cookie: jar.header(), origin: ORIGIN, "cf-connecting-ip": "2001:db8::77" },
    }),
    { ...env, ...overrides },
    ctx,
  );
  await waitOnExecutionContext(ctx);
  return res;
}

describe("traffic routes (Analytics Engine)", () => {
  test("503 with a plain message when analytics isn't configured", async () => {
    const s = await siteWithTraffic();
    const res = await callWithEnv(`${s.base}/status`, s.jar, { TRAFFIC_STORE: "ae" });
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: "analytics_unavailable" });
  });

  test("Analytics Engine failures become a 503, not a crash", async () => {
    const s = await siteWithTraffic();
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const realFetch = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) =>
      new Request(input, init).url.includes("analytics_engine")
        ? new Response("boom", { status: 500 })
        : realFetch(input, init),
    );
    const res = await callWithEnv(`${s.base}/live`, s.jar, {
      TRAFFIC_STORE: "ae",
      CF_ACCOUNT_ID: "acct",
      CF_API_TOKEN: "tok",
    });
    expect(res.status).toBe(503);
    expect(await res.json()).toMatchObject({ code: "analytics_error" });
  });

  test("the dev store is refused when deployed", async () => {
    const { getConfig } = await import("../src/env.ts");
    expect(() =>
      getConfig({
        ...env,
        ENVIRONMENT: "production",
        APP_ORIGIN: "https://app.example",
        EMAIL_TRANSPORT: "resend",
        RESEND_API_KEY: "re_x",
        TURNSTILE_VERIFY_URL: undefined,
        DOH_URL: undefined,
        TRAFFIC_STORE: "dev",
      } as never),
    ).toThrow("TRAFFIC_STORE=dev");
  });
});
