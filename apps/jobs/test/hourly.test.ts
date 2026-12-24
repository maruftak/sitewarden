import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb, schema } from "@soc/db";
import { newId } from "@soc/shared";
import type { Env } from "../src/env.ts";
import { jobsConfig } from "../src/env.ts";
import { HOUR_MS, rollupHour, rollupQueries } from "../src/jobs/rollups.ts";
import { runRetention } from "../src/jobs/retention.ts";
import { installWorld, makeSite, rows, useSites, world } from "./world.ts";

beforeEach(() => installWorld());
afterEach(() => vi.restoreAllMocks());

const NOW = Date.UTC(2026, 9, 5, 12, 30);
const HOUR = NOW - (NOW % HOUR_MS) - HOUR_MS;

describe("configuration", () => {
  test("test seams are refused when deployed; traffic source follows the environment", () => {
    const base = env as unknown as Env;
    const deployed = {
      ...base,
      ENVIRONMENT: "production",
      EMAIL_TRANSPORT: "resend",
      RESEND_API_KEY: "re_1",
      APP_ORIGIN: "https://app.example",
      DOH_URL: undefined,
    } as Env;
    const error = (over: Partial<Env>) => {
      try {
        jobsConfig({ ...deployed, ...over } as Env);
        return "";
      } catch (err) {
        return (err as Error).message;
      }
    };
    expect(jobsConfig(deployed).traffic).toEqual({ kind: "none" });
    expect(
      jobsConfig({ ...deployed, CF_ACCOUNT_ID: "a", CF_API_TOKEN: "t" } as Env).traffic,
    ).toEqual({ kind: "ae", accountId: "a", apiToken: "t", dataset: "soc_traffic" });
    expect(error({ DOH_URL: "https://d.test" })).toContain("DOH_URL");
    expect(error({ TELEGRAM_API_URL: "https://t.test" })).toContain("TELEGRAM_API_URL");
    expect(error({ TRAFFIC_STORE: "dev" })).toContain("TRAFFIC_STORE");
    expect(error({ EMAIL_TRANSPORT: "sink", MAIL_SINK_URL: "https://m.test" })).toContain("resend");
    expect(error({ APP_ORIGIN: "http://app.example" })).toContain("https");
    expect(error({ RESEND_API_KEY: undefined })).toContain("RESEND_API_KEY");
    expect(
      error({ ENVIRONMENT: "test", EMAIL_TRANSPORT: "sink", MAIL_SINK_URL: undefined }),
    ).toContain("MAIL_SINK_URL");
    expect(jobsConfig(base).traffic).toEqual({ kind: "dev" });
    // Validated once per env object.
    expect(jobsConfig(base)).toBe(jobsConfig(base));
  });
});

describe("rollups", () => {
  test("SQL covers every site in one go and refuses odd dataset names", () => {
    const q = rollupQueries("soc_traffic", HOUR, HOUR + HOUR_MS);
    expect(q.totals).toContain("GROUP BY site");
    expect(q.totals).toContain(`toDateTime(${HOUR / 1000})`);
    expect(() => rollupQueries("x; DROP", HOUR, HOUR + HOUR_MS)).toThrow("invalid dataset");
  });

  test("from Analytics Engine: org ids come from D1, unknown sites are ignored", async () => {
    const s = await makeSite();
    await useSites(s);
    const stranger = newId();
    const answers: Record<string, unknown[]> = {
      totals: [
        { site: s.siteId, views: 120, served: 900, bots: 30, attacks: 4 },
        { site: stranger, views: 9, served: 0, bots: 0, attacks: 0 },
      ],
      visitors: [
        { site: s.siteId, kind: "page", visitors: 300 },
        { site: s.siteId, kind: "pageview", visitors: 40 },
      ],
      countries: [
        { site: s.siteId, key: "GB", views: 80, served: 700 },
        { site: s.siteId, key: "BD", views: 20, served: 100 },
        { site: s.siteId, key: "TR", views: 0, served: 100 },
      ],
      paths: [{ site: s.siteId, key: "/menu", views: 70, served: 90 }],
    };
    world.http["https://api.cloudflare.com/client/v4/accounts/acc/analytics_engine/sql"] = async (
      req,
    ) => {
      const sql = await req.text();
      const key = sql.includes("count(DISTINCT")
        ? "visitors"
        : sql.includes("blob4 AS key")
          ? "countries"
          : sql.includes("blob3 AS key")
            ? "paths"
            : "totals";
      expect(req.headers.get("authorization")).toBe("Bearer tok");
      return Response.json({ data: answers[key] });
    };
    const ae = { ...env, TRAFFIC_STORE: "ae", CF_ACCOUNT_ID: "acc", CF_API_TOKEN: "tok" } as Env;
    expect(await rollupHour(ae, NOW)).toBe(1);
    const [row] = await (
      await createDb(env).forOrg(s.orgId).forSite(s.siteId)
    ).select(schema.rollupsHourly, {});
    expect(row).toMatchObject({
      hour: HOUR,
      pageviews: 120,
      visitors: 40,
      botRequests: 30,
      attackEvents: 4,
      topCountries: [
        ["GB", 80],
        ["BD", 20],
      ],
      topPaths: [["/menu", 70]],
    });
    world.http["https://api.cloudflare.com/client/v4/accounts/acc/analytics_engine/sql"] = () =>
      new Response("no", { status: 500 });
    await expect(rollupHour(ae, NOW)).rejects.toThrow("(500)");
  });

  test("from the local mirror, and nothing without a source", async () => {
    const s = await makeSite();
    await useSites(s);
    const db = createDb(env);
    await db.devTraffic.insert(s.siteId, HOUR + 60_000, {
      source: "snippet",
      kind: "pageview",
      path: "/",
      country: "GB",
      asn: "",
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
    });
    expect(await rollupHour(env, NOW)).toBe(1);
    const none = {
      ...env,
      ENVIRONMENT: "production",
      EMAIL_TRANSPORT: "resend",
      RESEND_API_KEY: "r",
      APP_ORIGIN: "https://a.example",
      DOH_URL: undefined,
    } as Env;
    expect(await rollupHour(none, NOW)).toBe(0);
    await useSites();
    expect(await rollupHour(env, NOW)).toBe(0);
  });
});

describe("retention", () => {
  test("expired events go for this hour's slice; deleted workspaces are purged", async () => {
    const s = await makeSite();
    const scope = await createDb(env).forOrg(s.orgId).forSite(s.siteId);
    const old = NOW - 20 * 86_400_000;
    await scope.insert(schema.securityEvents, [
      { id: newId(old), ts: old, source: "sdk", type: "request", severity: "low", ruleIds: [] },
      { id: newId(NOW), ts: NOW, source: "sdk", type: "request", severity: "low", ruleIds: [] },
    ]);
    // Run every hour of a day: each slice once.
    for (let h = 0; h < 24; h++) await runRetention(env, Date.UTC(2026, 9, 5, h, 41));
    expect(await rows("SELECT ts FROM security_events WHERE org_id = ?", s.orgId)).toEqual([
      { ts: NOW },
    ]);

    await env.DB.prepare("UPDATE organizations SET deleted_at = ? WHERE id = ?")
      .bind(NOW, s.orgId)
      .run();
    let summary = await runRetention(env, NOW);
    while (!summary.workspacesRemoved) summary = await runRetention(env, NOW);
    expect(await rows("SELECT id FROM organizations WHERE id = ?", s.orgId)).toEqual([]);
    expect(await rows("SELECT ts FROM security_events WHERE org_id = ?", s.orgId)).toEqual([]);
  });
});
