import { env } from "cloudflare:test";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { createDb, schema } from "@soc/db";
import { newId } from "@soc/shared";
import type { Env } from "../src/env.ts";
import { operatorWarnings, refreshTor, TOR_KEY, TOR_LIST_URL } from "../src/jobs/daily.ts";
import { DIGEST_AGE_MS, sendDigests } from "../src/jobs/digest.ts";
import { buildReport, reportWeek, reportWindow, sendWeeklyReports } from "../src/jobs/report.ts";
import { jobsConfig } from "../src/env.ts";
import { emailChannel, installWorld, makeSite, rows, world } from "./world.ts";

beforeEach(() => installWorld());
afterEach(() => vi.restoreAllMocks());

const NOW = Date.UTC(2026, 9, 5, 6, 7); // a Monday

describe("daily", () => {
  test("Tor exits are refreshed only from a believable list", async () => {
    const list = Array.from({ length: 150 }, (_, i) => `185.220.${Math.floor(i / 250)}.${i % 250}`);
    world.http[TOR_LIST_URL] = () => new Response([...list, "2001:db8::1", "junk", ""].join("\n"));
    expect(await refreshTor(env)).toBe(151);
    expect(((await env.INTEL.get<string[]>(TOR_KEY, "json")) ?? []).length).toBe(151);
    world.http[TOR_LIST_URL] = () => new Response("1.2.3.4\n");
    expect(await refreshTor(env)).toBe(0);
    world.http[TOR_LIST_URL] = () => new Response("", { status: 503 });
    expect(await refreshTor(env)).toBe(0);
    world.http[TOR_LIST_URL] = () => {
      throw new TypeError("offline");
    };
    expect(await refreshTor(env)).toBe(0);
  });

  test("the operator hears about yesterday's budget and usage", async () => {
    expect(await operatorWarnings(env, NOW)).toEqual([]);
    await env.INTEL.put("budget:2026-10-04", "81000");
    const withApi = { ...env, CF_ACCOUNT_ID: "acc", CF_API_TOKEN: "tok" } as Env;
    world.http["https://api.cloudflare.com/client/v4/graphql"] = () =>
      Response.json({
        data: {
          viewer: {
            accounts: [
              {
                d1AnalyticsAdaptiveGroups: [{ sum: { rowsRead: 10, rowsWritten: 92_000 } }],
                workersInvocationsAdaptive: [{ sum: { requests: 1_000 } }],
              },
            ],
          },
        },
      });
    const notes = await operatorWarnings(withApi, NOW);
    expect(notes[0]).toContain("tripped on 2026-10-04 at 81000 rows");
    expect(notes[1]).toBe("Usage on 2026-10-04 passed 90% of a free limit:");
    expect(world.mail).toEqual([
      expect.objectContaining({ to: "ops@app.test", subject: "Free-tier check for 2026-10-04" }),
    ]);
    // A failing usage API still sends the budget note.
    world.http["https://api.cloudflare.com/client/v4/graphql"] = () =>
      new Response("x", { status: 500 });
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    expect(await operatorWarnings({ ...withApi } as Env, NOW)).toHaveLength(1);
    expect(await operatorWarnings({ ...env, OWNER_EMAIL: undefined } as Env, NOW)).toEqual([]);
  });
});

async function queueIncident(orgId: string, siteId: string, channelId: string, sentAt: number) {
  const scope = await createDb(env).forOrg(orgId).forSite(siteId);
  const incidentId = newId(sentAt);
  await scope.insert(schema.incidents, {
    id: incidentId,
    status: "open",
    severity: "medium",
    riskScore: 45,
    title: "Scanner probing for admin pages",
    attackerKey: "203.0.113.5",
    firstSeen: sentAt,
    lastSeen: sentAt,
    eventCount: 4,
    techniques: [],
    summarySimple: "",
    summaryExpert: "",
    actions: [],
  });
  await createDb(env)
    .forOrg(orgId)
    .insert(schema.notifications, { id: newId(), incidentId, channelId, sentAt, status: "queued" });
  return incidentId;
}

describe("digests", () => {
  test("a channel gets one digest once its oldest item is a day old", async () => {
    const s = await makeSite();
    const ch = await emailChannel(s.orgId, "digest@shop.example");
    const t = NOW - DIGEST_AGE_MS - 1000;
    const a = await queueIncident(s.orgId, s.siteId, ch, t);
    await queueIncident(s.orgId, s.siteId, ch, t + 1000);
    expect(await sendDigests(env, t + 60_000)).toEqual({ orgs: 0, sent: 0 });
    expect(await sendDigests(env, NOW)).toEqual({ orgs: 1, sent: 1 });
    const [mail] = world.mail;
    expect(mail?.subject).toBe("Daily digest: 2 incidents to look at");
    expect(mail?.text).toContain(`/o/${s.orgId}/sites/${s.siteId}/incidents/${a}`);
    expect(await rows("SELECT status FROM notifications WHERE org_id = ?", s.orgId)).toEqual([
      { status: "sent" },
      { status: "sent" },
    ]);
    expect(await sendDigests(env, NOW + 1)).toEqual({ orgs: 0, sent: 0 });
  });

  test("paused, removed and failing channels", async () => {
    const s = await makeSite();
    const paused = await emailChannel(s.orgId, "paused@shop.example", { enabled: false });
    const failing = await emailChannel(s.orgId, "fail@shop.example");
    const t = NOW - DIGEST_AGE_MS - 1000;
    await queueIncident(s.orgId, s.siteId, paused, t);
    await queueIncident(s.orgId, s.siteId, failing, t);
    await queueIncident(s.orgId, s.siteId, newId(), t);
    vi.mocked(fetch).mockImplementationOnce(async () => new Response(null, { status: 500 }));
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    await sendDigests(env, NOW);
    const statuses = (
      await rows<{ status: string }>("SELECT status FROM notifications WHERE org_id = ?", s.orgId)
    )
      .map((r) => r.status)
      .sort();
    expect(statuses).toEqual(["failed", "suppressed", "suppressed"]);
  });
});

describe("weekly report", () => {
  test("window and week", () => {
    expect(reportWindow(NOW)).toBe(false); // Monday 06:07
    expect(reportWindow(Date.UTC(2026, 9, 5, 9))).toBe(true);
    expect(reportWindow(Date.UTC(2026, 9, 6, 23))).toBe(true);
    expect(reportWindow(Date.UTC(2026, 9, 7, 9))).toBe(false);
    expect(reportWeek(Date.UTC(2026, 9, 6, 23))).toBe("2026-10-05");
    expect(reportWeek(Date.UTC(2026, 9, 11, 23))).toBe("2026-10-05");
  });

  test("traffic, incidents, uptime, grade change and top fixes, to the owners", async () => {
    const at = Date.UTC(2026, 9, 5, 9);
    const s = await makeSite("Bakery");
    const site = await createDb(env).forOrg(s.orgId).forSite(s.siteId);
    await site.insert(schema.rollupsHourly, [
      { hour: at - 3_600_000, pageviews: 100, visitors: 40, botRequests: 30, attackEvents: 5 },
      { hour: at - 7_200_000, pageviews: 50, visitors: 10, botRequests: 0, attackEvents: 0 },
    ]);
    await queueIncident(s.orgId, s.siteId, newId(), at - 86_400_000);
    await site.insert(schema.uptimeChanges, [
      { id: newId(), ts: at - 2 * 86_400_000, status: "down", reason: "x" },
      { id: newId(), ts: at - 2 * 86_400_000 + 3_600_000, status: "up", reason: null },
    ]);
    await site.insert(schema.scanResults, [
      { id: newId(), ts: at - 9 * 86_400_000, kind: "full", score: 75, findings: [] },
      {
        id: newId(),
        ts: at - 86_400_000,
        kind: "full",
        score: 52,
        findings: [
          {
            id: "exposed:/.env",
            severity: "critical",
            title: "Your .env file is public",
            detail: "",
            fix: "Block it.",
          },
          { id: "headers", severity: "info", title: "Response headers", detail: "", fix: "" },
        ],
      },
    ]);
    const text = await buildReport(
      createDb(env),
      jobsConfig(env),
      { orgId: s.orgId, name: "Bakery" },
      at,
    );
    expect(text).toContain("Weekly report for Bakery");
    expect(text).toContain("- Visits: 50 (150 page views)");
    expect(text).toContain("- Bot requests: 30; attack attempts: 5");
    expect(text).toContain("- Incidents: 1 new (0 high or critical), 1 still open");
    expect(text).toContain("- Uptime: 99.4%");
    expect(text).toContain("- Security grade: F (was C)");
    expect(text).toContain(`1. ${s.domain}: Your .env file is public. Block it.`);

    expect(await sendWeeklyReports(env, NOW)).toBe(0);
    let sent = 0;
    for (let i = 0; i < 200 && (await env.INTEL.get(`report:2026-10-05`)) !== s.orgId; i++) {
      sent += await sendWeeklyReports(env, at);
    }
    expect(sent).toBeGreaterThan(0);
    expect(world.mail.some((m) => m.subject === "Your weekly soc-platform report: Bakery")).toBe(
      true,
    );
  });

  test("an agency's twelfth site is counted as fully as its first", async () => {
    const at = Date.UTC(2026, 9, 5, 9);
    const s = await makeSite("Agency");
    const org = createDb(env).forOrg(s.orgId);
    const ids = [s.siteId];
    for (let i = 1; i < 12; i++) {
      const id = newId();
      ids.push(id);
      await org.insert(schema.sites, {
        id,
        domainAscii: `client${i}.example.com`,
        domainDisplay: `client${i}.example.com`,
        publicKey: `pk_live_${id}`,
        secretKeyHash: "0".repeat(64),
        verifyToken: "t",
        verifiedAt: 1,
      });
    }
    // Every hour of the week on every site: 2,016 rows.
    await env.DB.prepare(
      "WITH RECURSIVE h(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM h WHERE n < 168) INSERT INTO rollups_hourly (org_id, site_id, hour, pageviews, visitors) SELECT ?1, s.id, ?2 - h.n * 3600000, 2, 1 FROM h, sites s WHERE s.org_id = ?1",
    )
      .bind(s.orgId, at)
      .run();
    const text = await buildReport(
      createDb(env),
      jobsConfig(env),
      { orgId: s.orgId, name: "Agency" },
      at,
    );
    expect(text.match(/- Visits: 168 \(336 page views\)/g)).toHaveLength(12);
  });

  test("a site with nothing yet still reads clearly", async () => {
    const s = await makeSite("Quiet");
    const text = await buildReport(
      createDb(env),
      jobsConfig(env),
      { orgId: s.orgId, name: "Quiet" },
      NOW,
    );
    expect(text).toContain("- Uptime: no checks yet");
    expect(text).toContain("- Security grade: not scanned yet");
    expect(text).not.toContain("Top fixes");
  });
});
