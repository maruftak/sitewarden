import { env } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import { createDb, schema } from "@soc/db";
import { newId } from "@soc/shared";
import { availability } from "../src/lib/uptime.ts";
import { call, me, owner, signIn, sql, sqlAll } from "./harness.ts";

type Owner = Awaited<ReturnType<typeof owner>>;

async function verifiedSite(o: Owner) {
  const res = await call(`/api/orgs/${o.orgId}/sites`, {
    jar: o.jar,
    csrf: o.csrf,
    body: { domain: `s${newId().slice(-8)}.example.com` },
  });
  const { site } = (await res.json()) as { site: { id: string } };
  await sql("UPDATE sites SET verified_at = ? WHERE id = ?", Date.now(), site.id);
  return site.id;
}

const scopeOf = (o: Owner, siteId: string) => createDb(env).forOrg(o.orgId).forSite(siteId);

describe("uptime", () => {
  test("availability from state changes", () => {
    const from = 0;
    const to = 1_000;
    expect(availability([], null, from, to)).toBeNull();
    expect(availability([], { ts: -5, status: "up" }, from, to)).toBe(100);
    expect(availability([{ ts: 900, status: "down" }], { ts: -5, status: "up" }, from, to)).toBe(
      90,
    );
    expect(availability([{ ts: 100, status: "up" }], { ts: -5, status: "down" }, from, to)).toBe(
      90,
    );
    expect(
      availability(
        [
          { ts: 500, status: "up" },
          { ts: 200, status: "down" },
          { ts: 600, status: "degraded" },
        ],
        null,
        from,
        to,
      ),
    ).toBe(70);
  });

  test("state, changes and availability; no history locally", async () => {
    const o = await owner();
    const siteId = await verifiedSite(o);
    const url = `/api/orgs/${o.orgId}/sites/${siteId}/uptime`;
    const empty = await call(url, { jar: o.jar });
    expect(await empty.json()).toEqual({
      state: null,
      availability: null,
      changes: [],
      series: null,
    });

    const now = Date.now();
    const scope = await scopeOf(o, siteId);
    await scope.insert(schema.uptimeState, {
      status: "up",
      since: now - 60_000,
      lastLatencyMs: 120,
      tlsExpiresAt: now + 9e9,
    });
    await scope.insert(schema.uptimeChanges, [
      { id: newId(), ts: now - 3_600_000, status: "down", reason: "The server answered 502" },
      { id: newId(), ts: now - 60_000, status: "up", latencyMs: 120 },
    ]);
    const res = await call(`${url}?range=24h`, { jar: o.jar });
    const body = (await res.json()) as {
      state: { status: string };
      availability: number;
      changes: { status: string; reason: string | null }[];
    };
    expect(body.state).toMatchObject({ status: "up", lastLatencyMs: 120 });
    expect(body.changes.map((x) => x.status)).toEqual(["up", "down"]);
    expect(body.availability).toBeLessThan(100);
    expect((await call(`${url}?range=1y`, { jar: o.jar })).status).toBe(400);
  });
});

describe("security scan", () => {
  test("latest result, history, and asking for a scan", async () => {
    const o = await owner();
    const siteId = await verifiedSite(o);
    const url = `/api/orgs/${o.orgId}/sites/${siteId}/scans`;
    expect(await (await call(url, { jar: o.jar })).json()).toEqual({
      latest: null,
      history: [],
      pending: false,
    });
    const scope = await scopeOf(o, siteId);
    const findings = [
      {
        id: "csp",
        severity: "medium",
        title: "No CSP",
        detail: "<script>x</script>",
        fix: "Add one",
      },
    ];
    await scope.insert(schema.scanResults, [
      { id: newId(), ts: Date.now() - 86_400_000, kind: "full", score: 72, findings: [] },
      { id: newId(), ts: Date.now() - 1000, kind: "full", score: 91, findings },
    ]);
    const res = (await (await call(url, { jar: o.jar })).json()) as {
      latest: { grade: string; findings: unknown[] };
      history: { grade: string }[];
    };
    expect(res.latest).toMatchObject({ grade: "A", findings });
    expect(res.history.map((h) => h.grade)).toEqual(["A", "C"]);

    const asked = await call(url, { jar: o.jar, csrf: o.csrf, body: {} });
    expect(asked.status).toBe(202);
    expect(await env.INTEL.get("scan:requested")).toBe("1");
    expect(((await (await call(url, { jar: o.jar })).json()) as { pending: boolean }).pending).toBe(
      true,
    );
    for (let i = 0; i < 2; i++) await call(url, { jar: o.jar, csrf: o.csrf, body: {} });
    expect((await call(url, { jar: o.jar, csrf: o.csrf, body: {} })).status).toBe(429);
    const audit = await sqlAll<{ action: string }>(
      "SELECT action FROM audit_log WHERE org_id = ? AND action = 'scan.request'",
      o.orgId,
    );
    expect(audit.length).toBeGreaterThan(0);
  });

  test("unverified sites aren't scanned; viewers can't ask", async () => {
    const o = await owner();
    const res = await call(`/api/orgs/${o.orgId}/sites`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { domain: `u${newId().slice(-8)}.example.com` },
    });
    const { site } = (await res.json()) as { site: { id: string } };
    const url = `/api/orgs/${o.orgId}/sites/${site.id}/scans`;
    expect((await call(url, { jar: o.jar, csrf: o.csrf, body: {} })).status).toBe(409);

    const viewer = await signIn();
    const v = await me(viewer.jar);
    await sql(
      "INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'viewer')",
      o.orgId,
      v.user.id,
    );
    expect((await call(url, { jar: viewer.jar, csrf: v.csrfToken, body: {} })).status).toBe(403);
  });
});

describe("long reports", () => {
  const seed = async (orgId: string, sites: number, days: number) => {
    const today = Math.floor(Date.now() / 86_400_000) * 86_400_000;
    for (let i = 0; i < sites; i++) {
      await sql(
        "WITH RECURSIVE d(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM d WHERE n < ?) INSERT INTO rollups_hourly (org_id, site_id, hour, pageviews) SELECT ?, ?, ? - n * 86400000, 1 FROM d",
        days - 1,
        orgId,
        `site-${i}`,
        today,
      );
    }
    return new Date(today - (days - 1) * 86_400_000).toISOString().slice(0, 10);
  };

  test("a year of several sites is complete", async () => {
    const o = await owner("Long Co");
    const from = await seed(o.orgId, 3, 390);
    const res = await call(`/api/orgs/${o.orgId}/reports?from=${from}`, { jar: o.jar });
    expect(((await res.json()) as { days: unknown[] }).days).toHaveLength(3 * 390);
  });

  test("one that can't be complete says so instead of leaving days out", async () => {
    const o = await owner("Huge Co");
    const from = await seed(o.orgId, 14, 390);
    const res = await call(`/api/orgs/${o.orgId}/reports?from=${from}`, { jar: o.jar });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: "too_large" });
  });
});

describe("reports", () => {
  test("daily rows per site, incidents by severity, CSV and range checks", async () => {
    const o = await owner();
    const siteId = await verifiedSite(o);
    const scope = await scopeOf(o, siteId);
    const day = Date.UTC(2026, 8, 10);
    await scope.insert(schema.rollupsHourly, [
      { hour: day + 3_600_000, pageviews: 10, visitors: 4, botRequests: 2, attackEvents: 1 },
      { hour: day + 7_200_000, pageviews: 5, visitors: 1, botRequests: 0, attackEvents: 0 },
      { hour: day + 86_400_000, pageviews: 7, visitors: 2, botRequests: 1, attackEvents: 0 },
    ]);
    await scope.insert(schema.incidents, {
      id: newId(day),
      status: "open",
      severity: "high",
      riskScore: 70,
      title: "x",
      attackerKey: "203.0.113.1",
      firstSeen: day + 1000,
      lastSeen: day + 1000,
      eventCount: 1,
      techniques: [],
      summarySimple: "",
      summaryExpert: "",
      actions: [],
    });
    const base = `/api/orgs/${o.orgId}/reports?from=2026-09-10&to=2026-09-11`;
    const res = (await (await call(base, { jar: o.jar })).json()) as {
      days: { day: string; pageviews: number; visitors: number }[];
      incidents: { severity: string; n: number }[];
    };
    expect(res.days.map((d) => [d.day, d.pageviews, d.visitors])).toEqual([
      ["2026-09-10", 15, 5],
      ["2026-09-11", 7, 2],
    ]);
    expect(res.incidents).toEqual([{ siteId, severity: "high", n: 1 }]);
    const csv = await call(`${base}&format=csv`, { jar: o.jar });
    expect(csv.headers.get("content-disposition")).toBe(
      'attachment; filename="report-2026-09-10-to-2026-09-11.csv"',
    );
    expect((await csv.text()).split("\r\n")[1]).toMatch(/^"2026-09-10","[^"]+","15","5","2","1"$/);
    expect(
      (await call(`/api/orgs/${o.orgId}/reports?from=2026-09-11&to=2026-09-10`, { jar: o.jar }))
        .status,
    ).toBe(400);
    expect(
      (await call(`/api/orgs/${o.orgId}/reports?from=2024-01-01&to=2026-01-01`, { jar: o.jar }))
        .status,
    ).toBe(400);
    expect(
      (await call(`/api/orgs/${o.orgId}/reports?from=2026-13-40`, { jar: o.jar })).status,
    ).toBe(400);
    expect((await call(`/api/orgs/${o.orgId}/reports`, { jar: o.jar })).status).toBe(200);
  });
});

describe("workspace", () => {
  test("settings, export without secrets, and deletion with a fresh sign-in", async () => {
    const o = await owner("Acme");
    const siteId = await verifiedSite(o);
    const patch = await call(`/api/orgs/${o.orgId}`, {
      method: "PATCH",
      jar: o.jar,
      csrf: o.csrf,
      body: { name: "Acme Ltd", weeklyReport: false },
    });
    expect(await patch.json()).toEqual({
      org: { id: o.orgId, name: "Acme Ltd", weeklyReport: false },
    });

    const exp = await call(`/api/orgs/${o.orgId}/export`, { jar: o.jar });
    expect(exp.headers.get("content-disposition")).toContain("attachment");
    const text = await exp.text();
    const data = JSON.parse(text) as { workspace: { name: string }; sites: { id: string }[] };
    expect(data.workspace.name).toBe("Acme Ltd");
    expect(data.sites.map((s) => s.id)).toEqual([siteId]);
    expect(text).not.toMatch(/secret_?key_?hash|verifyToken|configEncrypted|tokenHash/i);

    const wrong = await call(`/api/orgs/${o.orgId}`, {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
      body: { confirm: "Acme" },
    });
    expect(wrong.status).toBe(400);
    // A stale second factor isn't enough.
    await sql(
      "UPDATE sessions SET mfa_verified_at = ? WHERE token IS NOT NULL",
      Date.now() - 3_600_000,
    );
    const stale = await call(`/api/orgs/${o.orgId}`, {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
      body: { confirm: "Acme Ltd" },
    });
    expect(stale.status).toBe(403);
    expect(((await stale.json()) as { code: string }).code).toBe("reauth_required");
    await sql("UPDATE sessions SET mfa_verified_at = ? WHERE token IS NOT NULL", Date.now());
    const del = await call(`/api/orgs/${o.orgId}`, {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
      body: { confirm: "Acme Ltd" },
    });
    expect(del.status).toBe(204);
    expect((await call(`/api/orgs/${o.orgId}`, { jar: o.jar })).status).toBe(404);
    expect(await sqlAll("SELECT id FROM sites WHERE org_id = ?", o.orgId)).toEqual([]);
  });
});

describe("account", () => {
  test("export, and deletion that never leaves a team without an owner", async () => {
    const o = await owner("Team");
    const solo = await call("/api/orgs", { jar: o.jar, csrf: o.csrf, body: { name: "Just me" } });
    const { org: soloOrg } = (await solo.json()) as { org: { id: string } };
    const teammate = await signIn();
    const t = await me(teammate.jar);
    await sql(
      "INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'analyst')",
      o.orgId,
      t.user.id,
    );

    const exp = await call("/api/account/export", { jar: o.jar });
    const data = (await exp.json()) as { user: { email: string }; memberships: unknown[] };
    expect(data.memberships).toHaveLength(2);

    const blocked = await call("/api/account", {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
      body: { confirm: "delete my account" },
    });
    expect(blocked.status).toBe(409);
    expect(await blocked.json()).toMatchObject({ code: "sole_owner", workspaces: ["Team"] });
    expect(
      (
        await call("/api/account", {
          method: "DELETE",
          jar: o.jar,
          csrf: o.csrf,
          body: { confirm: "yes" },
        })
      ).status,
    ).toBe(400);

    // Hand over, then leave: the solo workspace goes with the account.
    await sql(
      "UPDATE memberships SET role = 'owner' WHERE org_id = ? AND user_id = ?",
      o.orgId,
      t.user.id,
    );
    const gone = await call("/api/account", {
      method: "DELETE",
      jar: o.jar,
      csrf: o.csrf,
      body: { confirm: "delete my account" },
    });
    expect(gone.status).toBe(204);
    expect((await call("/api/session", { jar: o.jar })).status).toBe(401);
    const [orgRow] = await sqlAll<{ deleted_at: number | null }>(
      "SELECT deleted_at FROM organizations WHERE id = ?",
      soloOrg.id,
    );
    expect(orgRow?.deleted_at).not.toBeNull();
    expect(await sqlAll("SELECT role FROM memberships WHERE org_id = ?", o.orgId)).toEqual([
      { role: "owner" },
    ]);

    // Someone without a second factor confirms with a fresh sign-in instead.
    await sql(
      "UPDATE sessions SET created_at = ? WHERE user_id = ?",
      Date.now() - 3_600_000,
      t.user.id,
    );
    const staleMember = await call("/api/account", {
      method: "DELETE",
      jar: teammate.jar,
      csrf: t.csrfToken,
      body: { confirm: "delete my account" },
    });
    expect(staleMember.status).toBe(403);
  });
});

describe("operator usage", () => {
  test("only operators see it; figures come from Cloudflare when configured", async () => {
    const o = await owner();
    expect((await call("/api/admin/usage", { jar: o.jar })).status).toBe(404);
    const { jar } = await signIn("operator@app.test");
    const res = await call("/api/admin/usage", { jar });
    expect(await res.json()).toMatchObject({ configured: false, lines: [], warning: null });
  });
});
