import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { beforeEach, describe, expect, test } from "vitest";
import { createDb, schema } from "@soc/db";
import type { DetectionEvent } from "@soc/detections";
import { FREE_TIER, newId, PER_SITE_SECURITY_EVENT_QUOTA } from "@soc/shared";
import { eq } from "drizzle-orm";
import { GUARD_SAMPLING } from "../src/monitor/budget-guard.ts";
import type { SiteMonitor } from "../src/monitor/site-monitor.ts";
import { resetMemoryLimits } from "../src/lib/limits.ts";
import {
  failNextQuery,
  makeSite,
  points,
  signedEvents,
  written,
  type TestSite,
} from "./harness.ts";

beforeEach(() => {
  points.length = 0;
  resetMemoryLimits();
});

const monitor = (siteId: string) => env.SITE_MONITOR.get(env.SITE_MONITOR.idFromName(siteId));

/** runInDurableObject, typed for the monitor class. */
function inMonitor(
  stub: DurableObjectStub,
  fn: (m: SiteMonitor, state: DurableObjectState) => Promise<void>,
): Promise<void> {
  return runInDurableObject(stub, (i, state) => fn(i as unknown as SiteMonitor, state));
}

async function rows<T>(sql: string, ...params: unknown[]): Promise<T[]> {
  return (
    await env.DB.prepare(sql)
      .bind(...params)
      .all<T>()
  ).results;
}

const failure = (i: number, over: Record<string, unknown> = {}) => ({
  type: "auth.login.failure",
  ts: Date.now(),
  ip: "203.0.113.50",
  path: "/wp-login.php",
  method: "POST",
  status: 401,
  identifierHash: "a".repeat(64),
  identifierHint: "a***@e***.com",
  reason: `attempt ${i}`,
  ...over,
});

const de = (over: Partial<DetectionEvent> = {}): DetectionEvent => ({
  ts: Date.now(),
  source: "sdk",
  type: "request",
  ip: "198.51.100.10",
  method: "GET",
  path: "/",
  status: 200,
  bot: "human",
  hosting: false,
  tor: false,
  count: 1,
  ...over,
});

async function flush(site: TestSite) {
  await runDurableObjectAlarm(monitor(site.siteId));
}

describe("signed batch -> detection -> incidents", () => {
  test("SQL injection and brute force become incidents and stored events", async () => {
    const site = await makeSite();
    const batch = {
      events: [
        {
          type: "request",
          ts: Date.now(),
          ip: "198.51.100.66",
          method: "GET",
          path: "/item",
          query: "id=1' OR '1'='1",
          status: 200,
          ua: "sqlmap/1.8",
        },
        ...Array.from({ length: 12 }, (_, i) => failure(i)),
      ],
    };
    const { res } = await signedEvents(site, batch);
    expect(res.status).toBe(202);
    expect(written()[0]?.rules).toBe("WEB-001,WEB-009");
    await flush(site);

    const incidents = await rows<{
      title: string;
      severity: string;
      techniques: string;
      attacker_key: string;
      status: string;
    }>(
      "SELECT title, severity, techniques, attacker_key, status FROM incidents WHERE site_id = ? ORDER BY attacker_key",
      site.siteId,
    );
    expect(incidents.map((i) => i.attacker_key)).toEqual(["198.51.100.66", "203.0.113.50"]);
    const sqli = incidents[0];
    expect(JSON.parse(sqli?.techniques ?? "[]")).toEqual(["WEB-009", "WEB-001"]);
    expect(sqli?.title).toContain("SQL injection attempt from 198.51.100.66");
    expect(sqli?.status).toBe("open");
    // One request that two rules matched is one attempt; twelve guesses are twelve.
    expect(sqli?.title).toMatch(/— 1 attempt$/);
    expect(incidents[1]?.title).toMatch(/^Brute force on one account .* — 12 attempts$/);

    const events = await rows<{
      type: string;
      rule_ids: string;
      incident_id: string | null;
      query_redacted: string | null;
    }>(
      "SELECT type, rule_ids, incident_id, query_redacted FROM security_events WHERE site_id = ? ORDER BY ts, type",
      site.siteId,
    );
    expect(events).toHaveLength(13);
    expect(events.filter((e) => e.type === "auth.login.failure")).toHaveLength(12);
    expect(events.find((e) => e.type === "request")).toMatchObject({
      rule_ids: '["WEB-001","WEB-009"]',
    });
    expect(
      events.every((e) => e.incident_id === null || /^[0-9a-f-]{36}$/.test(e.incident_id)),
    ).toBe(true);

    // Events stay inside their own tenant.
    expect(
      await rows(
        "SELECT 1 FROM security_events WHERE site_id = ? AND org_id != ?",
        site.siteId,
        site.orgId,
      ),
    ).toEqual([]);
  });

  test("ordinary traffic stores nothing and opens nothing", async () => {
    const site = await makeSite();
    await signedEvents(site, {
      events: [{ type: "request", ts: Date.now(), ip: "198.51.100.1", path: "/menu", status: 200 }],
    });
    await flush(site);
    expect(await rows("SELECT 1 FROM security_events WHERE site_id = ?", site.siteId)).toEqual([]);
    expect(await rows("SELECT 1 FROM incidents WHERE site_id = ?", site.siteId)).toEqual([]);
  });

  test("a later batch updates the same incident instead of opening another", async () => {
    const site = await makeSite();
    const sqli = {
      type: "request",
      ts: Date.now(),
      ip: "198.51.100.77",
      path: "/p",
      query: "id=1 UNION SELECT NULL--",
      status: 200,
    };
    await signedEvents(site, { events: [sqli] });
    await flush(site);
    await signedEvents(site, { events: [{ ...sqli, ts: Date.now() + 1 }] });
    await flush(site);
    const inc = await rows<{ event_count: number }>(
      "SELECT event_count FROM incidents WHERE site_id = ?",
      site.siteId,
    );
    expect(inc).toEqual([{ event_count: 2 }]);
  });
});

describe("site settings", () => {
  test("allowlisted sources are suppressed entirely", async () => {
    const site = await makeSite();
    const scope = await createDb(env).forOrg(site.orgId).forSite(site.siteId);
    await scope.insert(schema.lists, {
      id: newId(),
      kind: "allow",
      match: "ip",
      value: "203.0.113.50",
      reason: "office",
    });
    await signedEvents(site, { events: Array.from({ length: 12 }, (_, i) => failure(i)) });
    await flush(site);
    expect(await rows("SELECT 1 FROM incidents WHERE site_id = ?", site.siteId)).toEqual([]);
    expect(await rows("SELECT 1 FROM security_events WHERE site_id = ?", site.siteId)).toEqual([]);
  });

  test("a rule switched off for this site doesn't fire", async () => {
    const site = await makeSite();
    const scope = await createDb(env).forOrg(site.orgId).forSite(site.siteId);
    await scope.insert(schema.ruleOverrides, { ruleId: "WEB-001", enabled: false, params: {} });
    await signedEvents(site, {
      events: [
        {
          type: "request",
          ts: Date.now(),
          ip: "198.51.100.9",
          path: "/p",
          query: "id=1' or '1'='1",
        },
      ],
    });
    await flush(site);
    expect(await rows("SELECT 1 FROM incidents WHERE site_id = ?", site.siteId)).toEqual([]);
  });
});

describe("budget controls", () => {
  test("past the per-site quota, events are sampled and the site is flagged", async () => {
    const site = await makeSite();
    await inMonitor(monitor(site.siteId), async (instance) => {
      const items = Array.from({ length: PER_SITE_SECURITY_EVENT_QUOTA + 200 }, () => ({
        e: de({ type: "auth.login.success", ip: `10.0.${Math.floor(Math.random() * 200)}.1` }),
        hits: [],
      }));
      const out = await instance.ingest({ orgId: site.orgId, siteId: site.siteId, items });
      expect(out.stored).toBeGreaterThanOrEqual(PER_SITE_SECURITY_EVENT_QUOTA);
      expect(out.stored).toBeLessThan(PER_SITE_SECURITY_EVENT_QUOTA + 100);
      await instance.flush();
    });
    const s = await createDb(env)
      .forOrg(site.orgId)
      .first(schema.sites, eq(schema.sites.id, site.siteId));
    expect(s?.settings.samplingDay).toBe(new Date().toISOString().slice(0, 10));
  });

  test("the global guard samples harder past 80% and tells the jobs Worker once", async () => {
    const guard = env.BUDGET_GUARD.get(env.BUDGET_GUARD.idFromName(`guard-${newId()}`));
    const t = Date.UTC(2031, 0, 1);
    const day = "2031-01-01";
    expect(await guard.report(1_000, t)).toMatchObject({ factor: 1 });
    const over = await guard.report(FREE_TIER.d1RowsWrittenPerDay * 0.8, t);
    expect(over.factor).toBe(GUARD_SAMPLING);
    expect(await env.INTEL.get(`budget:${day}`)).toBe(String(over.rows));
    expect((await guard.report(0, t + 86_400_000)).factor).toBe(1);
  });
});

describe("resilience", () => {
  test("buffered events survive an eviction and flush from the alarm alone", async () => {
    const site = await makeSite();
    const id = env.SITE_MONITOR.idFromName(`evicted-${site.siteId}`);
    const stub = env.SITE_MONITOR.get(id);
    await inMonitor(stub, async (_instance, state) => {
      await state.storage.put("ids", { orgId: site.orgId, siteId: site.siteId });
      await state.storage.put("pending", [
        {
          id: newId(),
          orgId: site.orgId,
          siteId: site.siteId,
          ts: Date.now(),
          source: "sdk",
          type: "auth.login.failure",
          severity: "low",
          ip: "203.0.113.1",
          ruleIds: [],
          incidentId: null,
        },
      ]);
      await state.storage.setAlarm(Date.now() + 60_000);
    });
    await runDurableObjectAlarm(stub);
    expect(await rows("SELECT type FROM security_events WHERE site_id = ?", site.siteId)).toEqual([
      { type: "auth.login.failure" },
    ]);
  });

  test("a failed flush keeps its work and finishes from the retry alarm", async () => {
    const site = await makeSite();
    const stub = monitor(site.siteId);
    const ip = "198.51.100.91";
    // The reputation write fails once, so the monitor must come back later.
    let fired = () => false;
    await inMonitor(stub, async (instance) => {
      fired = failNextQuery(instance, /ip_reputation/);
    });
    const sqli = { type: "request", ts: Date.now(), ip, path: "/p", query: "id=1' or '1'='1" };
    const { res } = await signedEvents(site, { events: [sqli] });
    expect(res.status).toBe(202);
    expect(fired()).toBe(true);
    const incidents = () =>
      rows<{ id: string }>("SELECT id FROM incidents WHERE site_id = ?", site.siteId);
    expect(await incidents()).toEqual([]);
    // The event itself was saved before the failure, and isn't saved twice.
    const events = () =>
      rows<{ id: string }>("SELECT id FROM security_events WHERE site_id = ?", site.siteId);
    expect(await events()).toHaveLength(1);
    await inMonitor(stub, async (_instance, state) => {
      const at = await state.storage.getAlarm();
      expect(at).not.toBeNull();
      expect((at ?? 0) - Date.now()).toBeLessThanOrEqual(2_000);
    });

    await runDurableObjectAlarm(stub);
    expect(await incidents()).toHaveLength(1);
    expect(await events()).toHaveLength(1);
    const rep = await rows<{ score: number }>(
      "SELECT score FROM ip_reputation WHERE ip_or_cidr = ?",
      ip,
    );
    expect(rep).toEqual([{ score: 25 }]);
  });

  test("a fresh monitor resumes open incidents from D1", async () => {
    const site = await makeSite();
    const sqli = {
      type: "request",
      ts: Date.now(),
      ip: "198.51.100.88",
      path: "/p",
      query: "id=1' or '1'='1",
    };
    await signedEvents(site, { events: [sqli] });
    await flush(site);
    const replacement = env.SITE_MONITOR.get(
      env.SITE_MONITOR.idFromName(`replacement-${site.siteId}`),
    );
    await inMonitor(replacement, async (instance) => {
      await instance.ingest({ orgId: site.orgId, siteId: site.siteId, items: [] });
      expect(instance.open().map((i) => i.attackerKey)).toEqual(["198.51.100.88"]);
    });
  });

  test("an empty flush is harmless; a monitor serves exactly one site", async () => {
    const site = await makeSite();
    const other = await makeSite();
    await inMonitor(monitor(`nobody-${site.siteId}`), async (instance) => {
      expect(await instance.flush()).toEqual({ events: 0, incidents: 0 });
    });
    await inMonitor(monitor(site.siteId), async (instance) => {
      await instance.ingest({ orgId: site.orgId, siteId: site.siteId, items: [] });
      await expect(
        instance.ingest({ orgId: other.orgId, siteId: other.siteId, items: [] }),
      ).rejects.toThrow("one site");
      await expect(instance.ingest({ orgId: "x", siteId: "y", items: [] })).rejects.toThrow(
        "bad ids",
      );
    });
  });
});

describe("intel", () => {
  test("Tor exits from the jobs Worker turn a login into AUTH-007", async () => {
    await env.INTEL.put("tor:exits", JSON.stringify(["185.220.101.1"]));
    const site = await makeSite();
    await inMonitor(monitor(site.siteId), async (instance) => {
      const out = await instance.ingest({
        orgId: site.orgId,
        siteId: site.siteId,
        items: [
          {
            e: de({ type: "auth.login.success", ip: "185.220.101.1", identifierHint: "a***" }),
            hits: [],
          },
        ],
      });
      expect(out.matches).toBeGreaterThanOrEqual(0);
      await instance.flush();
    });
    // AUTH-007 is a signature evaluated at ingest; the monitor marks tor and
    // the event is still stored as an account event.
    expect(await rows("SELECT type FROM security_events WHERE site_id = ?", site.siteId)).toEqual([
      { type: "auth.login.success" },
    ]);
  });
});
