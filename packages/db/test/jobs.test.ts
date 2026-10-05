import { env } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import { newId } from "@soc/shared";
import { createDb, RETENTION_MS, RETENTION_SLICES, schema } from "../src/index.ts";

const db = () => createDb(env);
const DAY = 86_400_000;
const HEX = "0123456789abcdef";
const sliceOf = (id: string) =>
  (HEX.indexOf(id.at(-2) ?? "0") * 16 + HEX.indexOf(id.at(-1) ?? "0")) % RETENTION_SLICES;

async function org(name = "Org", deleted = false) {
  const owner = newId();
  const orgId = await db().organizations.create(name, owner);
  if (deleted) {
    await env.DB.prepare("UPDATE organizations SET deleted_at = ? WHERE id = ?")
      .bind(Date.now(), orgId)
      .run();
  }
  return orgId;
}

async function site(orgId: string, verified = true) {
  const id = newId();
  await db()
    .forOrg(orgId)
    .insert(schema.sites, {
      id,
      domainAscii: `${id}.example.com`,
      domainDisplay: `${id}.example.com`,
      publicKey: `pk_live_${id.replace(/-/g, "").slice(0, 24)}`,
      secretKeyHash: "x",
      verifyToken: "t",
      verifiedAt: verified ? Date.now() : null,
    });
  return id;
}

const count = async (table: string, orgId: string) =>
  (
    await env.DB.prepare(`SELECT count(*) AS n FROM ${table} WHERE org_id = ?`)
      .bind(orgId)
      .first<{ n: number }>()
  )?.n ?? 0;

describe("sites for jobs", () => {
  test("verified sites of live workspaces only", async () => {
    const live = await org();
    const gone = await org("Gone", true);
    const a = await site(live);
    await site(live, false);
    await site(gone);
    const refs = await db().jobs.verifiedSites(1000);
    expect(refs.filter((r) => r.orgId === live).map((r) => r.siteId)).toEqual([a]);
    expect(refs.some((r) => r.orgId === gone)).toBe(false);
  });

  test("a scan is due when never run, a week old, or asked for since", async () => {
    const o = await org();
    const s = await site(o);
    const now = Date.now();
    const due = async () =>
      (await db().jobs.dueScan(now, 7 * DAY)) !== null &&
      (await db().jobs.verifiedSites(1000)).length > 0;
    expect(await due()).toBe(true);
    // Scan every verified site so only this test's choices matter.
    for (const r of await db().jobs.verifiedSites(1000)) {
      await (
        await db().forOrg(r.orgId).forSite(r.siteId)
      ).insert(schema.scanResults, {
        id: newId(),
        ts: now - DAY,
        kind: "full",
        score: 90,
      });
    }
    expect(await db().jobs.dueScan(now, 7 * DAY)).toBeNull();
    await db().forOrg(o).update(schema.sites, { scanRequestedAt: now }, undefined);
    expect((await db().jobs.dueScan(now, 7 * DAY))?.siteId).toBe(s);
    expect(await db().jobs.dueScan(now + 8 * DAY, 7 * DAY)).not.toBeNull();
  });
});

describe("retention", () => {
  test("expired rows go, recent rows stay, other slices and the budget are respected", async () => {
    const o = await org();
    const s = await site(o);
    const now = Date.now();
    const scope = await db().forOrg(o).forSite(s);
    const old = (ms: number) => now - ms - DAY;
    const fresh = now - DAY;
    await scope.insert(
      schema.securityEvents,
      [old(RETENTION_MS.events), fresh].map((ts) => ({
        id: newId(ts),
        ts,
        source: "sdk" as const,
        type: "request",
        severity: "low" as const,
        ruleIds: [],
      })),
    );
    for (const lastSeen of [old(RETENTION_MS.incidents), fresh]) {
      await scope.insert(schema.incidents, {
        id: newId(lastSeen),
        status: "resolved",
        severity: "low",
        riskScore: 10,
        title: "t",
        attackerKey: "203.0.113.1",
        firstSeen: lastSeen,
        lastSeen,
        eventCount: 1,
        techniques: [],
        summarySimple: "",
        summaryExpert: "",
        actions: [],
      });
    }
    await scope.insert(schema.rollupsHourly, [
      { hour: old(RETENTION_MS.history) - (now % 3_600_000) },
      { hour: fresh - (fresh % 3_600_000) },
    ]);
    await scope.insert(schema.lists, [
      {
        id: newId(),
        kind: "block",
        match: "ip",
        value: "203.0.113.2",
        expiresAt: old(RETENTION_MS.expired),
      },
      { id: newId(), kind: "block", match: "ip", value: "203.0.113.3", expiresAt: null },
    ]);
    await db()
      .forOrg(o)
      .insert(schema.auditLog, [
        { id: newId(), actorId: "x", action: "old", ts: old(RETENTION_MS.history) },
        { id: newId(), actorId: "x", action: "new", ts: fresh },
      ]);

    const mine = sliceOf(s);
    const other = (mine + 1) % RETENTION_SLICES;
    expect(await db().jobs.purgeExpired(now, other, 10_000)).not.toHaveProperty("security_events");
    expect(await count("security_events", o)).toBe(2);

    // A budget of one deletes one row.
    const first = await db().jobs.purgeExpired(now, mine, 1);
    expect(Object.values(first).reduce((a, b) => a + b, 0)).toBe(1);

    await db().jobs.purgeExpired(now, mine, 10_000);
    for (const t of ["security_events", "incidents", "rollups_hourly", "lists"]) {
      expect(await count(t, o), t).toBe(1);
    }
    if (sliceOf(o) === mine) expect(await count("audit_log", o)).toBe(1);
    const [left] = await scope.select(schema.securityEvents, {});
    expect(left?.ts).toBe(fresh);
  });
});

describe("batch helpers", () => {
  test("uptime states and rollups for many sites in one go", async () => {
    const o = await org();
    const a = await site(o);
    const b = await site(o);
    const now = Date.now();
    await (
      await db().forOrg(o).forSite(a)
    ).insert(schema.uptimeState, { status: "down", since: now });
    const states = await db().jobs.uptimeStates([
      { orgId: o, siteId: a },
      { orgId: o, siteId: b },
    ]);
    expect(states.map((s) => [s.siteId, s.status])).toEqual([[a, "down"]]);
    expect(await db().jobs.uptimeStates([])).toEqual([]);

    const hour = now - (now % 3_600_000);
    const rows = Array.from({ length: 12 }, (_, i) => ({
      orgId: o,
      siteId: i % 2 ? a : b,
      hour: hour - i * 3_600_000,
      pageviews: i,
    }));
    expect(await db().jobs.insertRollups(rows)).toBe(12);
    // Re-running an hour changes nothing.
    await db().jobs.insertRollups(rows.map((r) => ({ ...r, pageviews: 999 })));
    const stored = await (await db().forOrg(o).forSite(a)).select(schema.rollupsHourly, {});
    expect(stored).toHaveLength(6);
    expect(stored.every((r) => r.pageviews !== 999)).toBe(true);
    await expect(db().jobs.insertRollups([{ orgId: "x", siteId: a, hour }])).rejects.toThrow(
      "invalid id",
    );
    expect(await db().jobs.insertRollups([])).toBe(0);
  });
});

describe("deleted workspaces", () => {
  test("are purged in budgeted chunks, then removed", async () => {
    const o = await org("Leaving");
    const s = await site(o);
    const scope = await db().forOrg(o).forSite(s);
    const now = Date.now();
    await scope.insert(
      schema.securityEvents,
      Array.from({ length: 30 }, (_, i) => ({
        id: newId(now + i),
        ts: now + i,
        source: "sdk" as const,
        type: "request",
        severity: "low" as const,
        ruleIds: [],
      })),
    );
    await expect(db().jobs.purgeOrg(o, 100)).rejects.toThrow("not deleted");
    await env.DB.prepare("UPDATE organizations SET deleted_at = ? WHERE id = ?").bind(now, o).run();
    expect(await db().jobs.deletedOrgs(100)).toContain(o);

    const partial = await db().jobs.purgeOrg(o, 10);
    expect(partial).toEqual({ rows: 10, done: false });
    expect(await count("security_events", o)).toBe(20);
    let result = partial;
    while (!result.done) result = await db().jobs.purgeOrg(o, 25);
    for (const t of ["security_events", "sites", "memberships"]) {
      expect(await count(t, o), t).toBe(0);
    }
    expect(await db().organizations.get(o)).toBeNull();
    expect(await db().jobs.deletedOrgs(100)).not.toContain(o);
    expect(await db().jobs.purgeOrg(o, 10)).toEqual({ rows: 0, done: true });
    await expect(db().jobs.purgeOrg("nope", 10)).rejects.toThrow("invalid id");
  });
});

describe("digests and reports", () => {
  test("queued notifications and report workspaces", async () => {
    const o = await org("Digest");
    const scope = db().forOrg(o);
    const now = Date.now();
    await scope.insert(schema.notifications, [
      { id: newId(), incidentId: newId(), channelId: newId(), sentAt: now, status: "queued" },
      { id: newId(), incidentId: newId(), channelId: newId(), sentAt: now, status: "sent" },
    ]);
    const queued = (await db().jobs.queuedNotifications(1000)).filter((q) => q.orgId === o);
    expect(queued).toHaveLength(1);

    const quiet = await org("Quiet");
    await env.DB.prepare("UPDATE organizations SET weekly_report = 0 WHERE id = ?")
      .bind(quiet)
      .run();
    const ids = (await db().jobs.reportOrgs("", 1000)).map((r) => r.orgId);
    expect(ids).toContain(o);
    expect(ids).not.toContain(quiet);
    expect((await db().jobs.reportOrgs(o, 1000)).every((r) => r.orgId > o)).toBe(true);
  });
});
