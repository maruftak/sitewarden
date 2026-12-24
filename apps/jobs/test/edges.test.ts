/** Edge cases the main job tests don't reach. */
import {
  createExecutionContext,
  createScheduledController,
  env,
  waitOnExecutionContext,
} from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb, schema } from "@soc/db";
import { newId } from "@soc/shared";
import worker from "../src/index.ts";
import type { Env } from "../src/env.ts";
import { CT_LOG_URL, checkCertificate } from "../src/jobs/certificates.ts";
import { operatorWarnings } from "../src/jobs/daily.ts";
import { DIGEST_AGE_MS, sendDigests } from "../src/jobs/digest.ts";
import { sendWeeklyReports } from "../src/jobs/report.ts";
import { rollupHour, HOUR_MS } from "../src/jobs/rollups.ts";
import { runScan } from "../src/jobs/scan.ts";
import * as uptime from "../src/jobs/uptime.ts";
import {
  emailChannel,
  installWorld,
  makeSite,
  publicHost,
  rows,
  useSites,
  world,
} from "./world.ts";

beforeEach(() => installWorld());
afterEach(() => vi.restoreAllMocks());

const STEP = 5 * 60_000;
const at = (d: number) => Math.floor(d / STEP) * STEP;

describe("uptime edges", () => {
  test("slow and recovered-from-slow change state quietly; failed deliveries are logged", async () => {
    const s = await makeSite();
    await useSites(s);
    await emailChannel(s.orgId, "ops@shop.example");
    await emailChannel(s.orgId, "critical-only@shop.example", { minSeverity: "critical" });
    publicHost(s.domain);
    world.http[`https://${s.domain}/`] = () => new Response("ok");
    const t0 = at(Date.UTC(2026, 9, 5, 9));
    await uptime.checkUptime(env, t0);
    // Every response now takes five seconds: slow, not down.
    let clock = t0;
    const slow = vi.spyOn(Date, "now").mockImplementation(() => (clock += 5_000));
    expect(await uptime.checkUptime(env, t0 + STEP)).toEqual({ checked: 1, changed: 1 });
    slow.mockRestore();
    expect(await uptime.checkUptime(env, t0 + 2 * STEP)).toEqual({ checked: 1, changed: 1 });
    expect(world.mail).toEqual([]);

    // Down, but the mail provider is failing: logged by name, nothing thrown.
    world.http[`https://${s.domain}/`] = () => new Response("x", { status: 500 });
    vi.mocked(fetch).mockImplementation(async (input, init) => {
      const req = new Request(input, init);
      if (req.url === "https://mail.test/mail") return new Response(null, { status: 500 });
      const url = new URL(req.url);
      if (url.hostname === "cloudflare-dns.com") {
        return Response.json({
          Status: 0,
          Answer:
            url.searchParams.get("type") === "A"
              ? [{ name: s.domain, type: 1, data: "93.184.216.34" }]
              : [],
        });
      }
      return new Response("x", { status: 500 });
    });
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    await uptime.checkUptime(env, t0 + 3 * STEP);
    expect(error).toHaveBeenCalledWith("health alert failed", "email", "Error");
  });
});

describe("certificate edges", () => {
  test("one day left reads as singular", async () => {
    const s = await makeSite();
    await useSites(s);
    await emailChannel(s.orgId);
    const now = Date.UTC(2026, 9, 5, 0, 0);
    await (
      await createDb(env).forOrg(s.orgId).forSite(s.siteId)
    ).insert(schema.uptimeState, {
      status: "up",
      since: now,
    });
    world.http[CT_LOG_URL] = () =>
      Response.json([{ name_value: s.domain, not_after: "2026-10-06T12:00:00", not_before: "x" }]);
    await checkCertificate(env, now);
    expect(world.mail[0]?.subject).toBe(
      `[Certificate] ${s.domain}'s HTTPS certificate expires in 1 day`,
    );
  });
});

describe("rollup edges", () => {
  test("odd Analytics Engine answers, long country lists and quiet sites", async () => {
    const a = await makeSite();
    const b = await makeSite();
    await useSites(a, b);
    const now = Date.UTC(2026, 9, 5, 12, 30);
    const sqlUrl = "https://api.cloudflare.com/client/v4/accounts/acc/analytics_engine/sql";
    world.http[sqlUrl] = async (req) => {
      const q = await req.text();
      if (q.includes("count(DISTINCT")) return Response.json({ nope: true });
      if (q.includes("blob4 AS key")) {
        return Response.json({
          data: ["GB", "BD", "TR", "US", "DE", "FR", "IN"].map((key, i) => ({
            site: a.siteId,
            key,
            views: 0,
            served: 10 - i,
          })),
        });
      }
      if (q.includes("blob3 AS key")) return Response.json({ data: [] });
      return Response.json({ data: [{ site: a.siteId, served: 7 }, { site: b.siteId }, {}] });
    };
    const ae = { ...env, TRAFFIC_STORE: "ae", CF_ACCOUNT_ID: "acc", CF_API_TOKEN: "tok" } as Env;
    expect(await rollupHour(ae, now)).toBe(2);
    const [row] = await (
      await createDb(env).forOrg(a.orgId).forSite(a.siteId)
    ).select(schema.rollupsHourly, {});
    expect(row?.pageviews).toBe(7);
    expect(row?.topCountries).toHaveLength(5);
    expect(row?.visitors).toBe(0);
    // Local mirror: a site with no traffic that hour gets no row.
    expect(await rollupHour(env, now + HOUR_MS * 24)).toBe(0);
  });
});

describe("message edges", () => {
  test("usage under the line sends nothing; failing report mail is logged", async () => {
    world.http["https://api.cloudflare.com/client/v4/graphql"] = () =>
      Response.json({ data: { viewer: { accounts: [{}] } } });
    const quiet = { ...env, CF_ACCOUNT_ID: "a", CF_API_TOKEN: "t" } as Env;
    expect(await operatorWarnings(quiet, Date.UTC(2026, 8, 1, 6))).toEqual([]);
    expect(world.mail).toEqual([]);

    // A workspace whose owner has no address is skipped.
    await createDb(env).organizations.create("Ghost", newId());
    const s = await makeSite("Loud");
    vi.mocked(fetch).mockImplementation(async (input, init) => {
      const req = new Request(input, init);
      return req.url === "https://mail.test/mail"
        ? new Response(null, { status: 500 })
        : new Response("x");
    });
    const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const monday = Date.UTC(2026, 9, 12, 9);
    for (let i = 0; i < 200 && (await env.INTEL.get("report:2026-10-12")) !== s.orgId; i++) {
      await sendWeeklyReports(env, monday);
    }
    expect(error).toHaveBeenCalledWith("weekly report failed", "Error");
    expect(await sendWeeklyReports(env, monday)).toBe(0);
  });

  test("a digest for incidents that are gone is suppressed", async () => {
    const s = await makeSite();
    const ch = await emailChannel(s.orgId);
    const t = Date.UTC(2026, 9, 5) - DIGEST_AGE_MS - 1;
    await createDb(env).forOrg(s.orgId).insert(schema.notifications, {
      id: newId(),
      incidentId: newId(),
      channelId: ch,
      sentAt: t,
      status: "queued",
    });
    await sendDigests(env, Date.UTC(2026, 9, 5));
    expect(await rows("SELECT status FROM notifications WHERE org_id = ?", s.orgId)).toEqual([
      { status: "suppressed" },
    ]);
  });
});

describe("scan edges", () => {
  test("a failing resolver for email records counts as no records", async () => {
    const s = await makeSite();
    vi.mocked(fetch).mockImplementation(async () => new Response("x", { status: 500 }));
    const out = await runScan(env, { ...s, domainAscii: s.domain, timezone: "UTC" }, Date.now());
    expect(out.findings.map((f) => f.id)).toEqual(["unreachable", "spf", "dmarc", "dkim"]);
  });
});

test("a job that throws something odd is still logged", async () => {
  vi.spyOn(uptime, "checkUptime").mockRejectedValue("odd");
  const error = vi.spyOn(console, "error").mockImplementation(() => undefined);
  const ctx = createExecutionContext();
  await worker.scheduled(
    createScheduledController({ cron: "* * * * *", scheduledTime: 0 }),
    env,
    ctx,
  );
  await waitOnExecutionContext(ctx);
  expect(error).toHaveBeenCalledWith("job failed", "uptime", "unknown");
});
