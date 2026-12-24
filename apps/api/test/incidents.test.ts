import { env } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import { createDb, schema } from "@soc/db";
import { newId } from "@soc/shared";
import { call, me, owner, signIn, sql, sqlAll } from "./harness.ts";

type Owner = Awaited<ReturnType<typeof owner>>;

async function addSite(
  o: Owner,
  domain = `s${Date.now()}${Math.random().toString(16).slice(2, 6)}.example.com`,
) {
  const res = await call(`/api/orgs/${o.orgId}/sites`, {
    jar: o.jar,
    csrf: o.csrf,
    body: { domain },
  });
  const { site } = (await res.json()) as { site: { id: string } };
  return site.id;
}

/** Seeds an incident and its events the way the site monitor writes them. */
async function seedIncident(
  o: Owner,
  siteId: string,
  over: { ip?: string; rules?: string[]; title?: string; risk?: number; ago?: number } = {},
) {
  const scope = await createDb(env).forOrg(o.orgId).forSite(siteId);
  const ip = over.ip ?? "203.0.113.50";
  const now = Date.now() - (over.ago ?? 0);
  const id = newId(now);
  await scope.insert(schema.incidents, {
    id,
    status: "open",
    severity: "high",
    riskScore: over.risk ?? 70,
    title: over.title ?? `Credential stuffing from ${ip}`,
    attackerKey: ip,
    firstSeen: now - 60_000,
    lastSeen: now,
    eventCount: 3,
    techniques: over.rules ?? ["AUTH-002"],
    summarySimple: "Someone is trying many passwords.",
    summaryExpert: "AUTH-002: 3 failed logins",
    actions: ["Block this address"],
    snapshot: { possibleSuccess: false },
  });
  await scope.insert(schema.securityEvents, [
    {
      id: newId(now - 30_000),
      ts: now - 30_000,
      source: "sdk",
      type: "auth.login.failure",
      severity: "high",
      ip,
      path: "/login",
      ruleIds: ["AUTH-002"],
      incidentId: id,
      queryRedacted: "next=<script>alert(1)</script>",
    },
    {
      id: newId(now - 20_000),
      ts: now - 20_000,
      source: "sdk",
      type: "auth.login.failure",
      severity: "low",
      ip,
      path: "/login",
      ruleIds: [],
    },
    {
      id: newId(now - 10_000),
      ts: now - 10_000,
      source: "sdk",
      type: "auth.login.success",
      severity: "low",
      ip: "198.51.100.1",
      path: "/login",
      ruleIds: [],
    },
  ]);
  return id;
}

describe("incident queue and detail", () => {
  test("org queue is sorted by risk and names each site", async () => {
    const o = await owner("Queue Co");
    const a = await addSite(o, "queue-a.example.com");
    const b = await addSite(o, "queue-b.example.com");
    await seedIncident(o, a, { risk: 40, ip: "203.0.113.1" });
    await seedIncident(o, b, { risk: 90, ip: "203.0.113.2" });
    const res = await call(`/api/orgs/${o.orgId}/incidents`, { jar: o.jar });
    const { incidents } = (await res.json()) as {
      incidents: { riskScore: number; domain: string }[];
    };
    expect(incidents.map((i) => [i.riskScore, i.domain])).toEqual([
      [90, "queue-b.example.com"],
      [40, "queue-a.example.com"],
    ]);
  });

  test("detail returns the incident's own events and redacted payloads as data", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const id = await seedIncident(o, siteId);
    const res = await call(`/api/orgs/${o.orgId}/sites/${siteId}/incidents/${id}`, { jar: o.jar });
    const body = (await res.json()) as {
      incident: { id: string; techniques: string[] };
      events: { ip: string; query: string | null }[];
      reputation: null;
    };
    expect(body.incident).toMatchObject({ id, techniques: ["AUTH-002"] });
    expect(body.events).toHaveLength(2);
    expect(body.events.every((e) => e.ip === "203.0.113.50")).toBe(true);
    expect(body.events.some((e) => e.query === "next=<script>alert(1)</script>")).toBe(true);
    expect(body.reputation).toBeNull();
    expect(JSON.stringify(body)).not.toContain("snapshot");
    expect(
      (await call(`/api/orgs/${o.orgId}/sites/${siteId}/incidents/${newId()}`, { jar: o.jar }))
        .status,
    ).toBe(404);
  });

  test("status filter", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const id = await seedIncident(o, siteId);
    const base = `/api/orgs/${o.orgId}/sites/${siteId}/incidents`;
    await call(`${base}/${id}/status`, { jar: o.jar, csrf: o.csrf, body: { status: "resolved" } });
    expect(
      ((await (await call(base, { jar: o.jar })).json()) as { incidents: unknown[] }).incidents,
    ).toEqual([]);
    expect(
      (
        (await (await call(`${base}?status=resolved`, { jar: o.jar })).json()) as {
          incidents: unknown[];
        }
      ).incidents,
    ).toHaveLength(1);
    expect(
      (
        (await (await call(`${base}?status=all`, { jar: o.jar })).json()) as {
          incidents: unknown[];
        }
      ).incidents,
    ).toHaveLength(1);
    expect((await call(`${base}?status=bogus`, { jar: o.jar })).status).toBe(400);
  });
});

describe("analyst actions", () => {
  test("acknowledge and resolve are audited", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const id = await seedIncident(o, siteId);
    const url = `/api/orgs/${o.orgId}/sites/${siteId}/incidents/${id}/status`;
    expect(
      (await call(url, { jar: o.jar, csrf: o.csrf, body: { status: "acknowledged" } })).status,
    ).toBe(200);
    expect(
      (await call(url, { jar: o.jar, csrf: o.csrf, body: { status: "false_positive" } })).status,
    ).toBe(400);
    expect(
      (
        await call(url.replace(id, newId()), {
          jar: o.jar,
          csrf: o.csrf,
          body: { status: "resolved" },
        })
      ).status,
    ).toBe(404);
    const audit = await env.DB.prepare(
      "SELECT action FROM audit_log WHERE org_id = ? AND target = ?",
    )
      .bind(o.orgId, id)
      .all();
    expect(audit.results).toEqual([{ action: "incident.acknowledged" }]);
  });

  test("not an attack: marks false positive and, for admins, allowlists the source", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const id = await seedIncident(o, siteId, { ip: "198.51.100.200" });
    const res = await call(`/api/orgs/${o.orgId}/sites/${siteId}/incidents/${id}/false-positive`, {
      jar: o.jar,
      csrf: o.csrf,
      body: { allowlist: true },
    });
    expect(await res.json()).toEqual({ status: "false_positive", allowlisted: true });
    const lists = (await (
      await call(`/api/orgs/${o.orgId}/sites/${siteId}/lists`, { jar: o.jar })
    ).json()) as { entries: { kind: string; value: string }[] };
    expect(lists.entries).toEqual([
      expect.objectContaining({ kind: "allow", value: "198.51.100.200" }),
    ]);
    expect(
      (
        await call(`/api/orgs/${o.orgId}/sites/${siteId}/incidents/${newId()}/false-positive`, {
          jar: o.jar,
          csrf: o.csrf,
          body: {},
        })
      ).status,
    ).toBe(404);
  });

  test("viewers can read but not act; analysts can't allowlist", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const id = await seedIncident(o, siteId);
    const viewer = await signIn();
    const analyst = await signIn();
    const vUser = (await me(viewer.jar)).user.id;
    const aUser = (await me(analyst.jar)).user.id;
    await sql(
      "INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'viewer'), (?, ?, 'analyst')",
      o.orgId,
      vUser,
      o.orgId,
      aUser,
    );
    const base = `/api/orgs/${o.orgId}/sites/${siteId}/incidents/${id}`;
    const v = await me(viewer.jar);
    expect((await call(base, { jar: viewer.jar })).status).toBe(200);
    expect(
      (
        await call(`${base}/status`, {
          jar: viewer.jar,
          csrf: v.csrfToken,
          body: { status: "resolved" },
        })
      ).status,
    ).toBe(403);
    const a = await me(analyst.jar);
    expect(
      (
        await call(`${base}/false-positive`, {
          jar: analyst.jar,
          csrf: a.csrfToken,
          body: { allowlist: true },
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await call(`${base}/false-positive`, {
          jar: analyst.jar,
          csrf: a.csrfToken,
          body: { allowlist: false },
        })
      ).status,
    ).toBe(200);
  });
});

describe("attacker profile", () => {
  test("one address across this org's sites, never another org's", async () => {
    const o = await owner("Profile Co");
    const a = await addSite(o, "profile-a.example.com");
    const b = await addSite(o, "profile-b.example.com");
    await seedIncident(o, a, { ip: "203.0.113.99" });
    await seedIncident(o, b, { ip: "203.0.113.99" });
    const stranger = await owner("Stranger");
    await seedIncident(stranger, await addSite(stranger), { ip: "203.0.113.99" });
    await createDb(env).ipReputation.record("203.0.113.99", ["brute_force"], true);
    await createDb(env).ipReputation.record("203.0.113.99", ["brute_force"], true);

    const res = await call(`/api/orgs/${o.orgId}/attackers/203.0.113.99`, { jar: o.jar });
    const body = (await res.json()) as {
      sites: { domain: string }[];
      incidents: unknown[];
      events: { domain: string }[];
      techniques: string[];
      reputation: { score: number; otherSites: number };
    };
    expect(body.sites.map((s) => s.domain).sort()).toEqual([
      "profile-a.example.com",
      "profile-b.example.com",
    ]);
    expect(body.incidents).toHaveLength(2);
    expect(body.events).toHaveLength(4);
    expect(body.techniques).toEqual(["AUTH-002"]);
    expect(body.reputation).toMatchObject({ score: 50, otherSites: 1 });
    expect((await call(`/api/orgs/${o.orgId}/attackers/not-an-ip!`, { jar: o.jar })).status).toBe(
      400,
    );
  });

  test("an org with no sites gets an empty profile", async () => {
    const o = await owner("Empty");
    const res = await call(`/api/orgs/${o.orgId}/attackers/203.0.113.5`, { jar: o.jar });
    expect(await res.json()).toMatchObject({
      events: [],
      incidents: [],
      sites: [],
      lastSeen: null,
    });
  });
});

describe("logins", () => {
  test("success and failure series with risky-login incidents", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    await seedIncident(o, siteId, { rules: ["AUTH-002", "AUTH-004"], ip: "203.0.113.70" });
    await seedIncident(o, siteId, { rules: ["WEB-001"], ip: "203.0.113.71" });
    const res = await call(`/api/orgs/${o.orgId}/sites/${siteId}/logins?range=24h`, { jar: o.jar });
    const body = (await res.json()) as {
      totals: Record<string, number>;
      series: unknown[];
      risky: { techniques: string[] }[];
    };
    expect(body.totals).toEqual({ success: 2, failure: 4, mfaFailure: 0 });
    expect(body.series).toHaveLength(24);
    expect(body.risky.map((r) => r.techniques)).toEqual([["AUTH-002", "AUTH-004"]]);
  });
});

describe("indicator export", () => {
  test("CSV and JSON list the attacker's indicators; spreadsheet formulas stay text", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const id = await seedIncident(o, siteId, { ip: "203.0.113.77" });
    const scope = await createDb(env).forOrg(o.orgId).forSite(siteId);
    await scope.insert(schema.securityEvents, {
      id: newId(Date.now() - 5_000),
      ts: Date.now() - 5_000,
      source: "sdk",
      type: "request",
      severity: "high",
      ip: "203.0.113.77",
      asn: 64500,
      userAgent: '=HYPERLINK("https://evil.example")',
      path: "/admin",
      ruleIds: ["WEB-005"],
      incidentId: id,
    });
    const base = `/api/orgs/${o.orgId}/sites/${siteId}/incidents/${id}/iocs`;

    const csv = await call(base, { jar: o.jar });
    expect(csv.status).toBe(200);
    expect(csv.headers.get("content-type")).toBe("text/csv; charset=utf-8");
    expect(csv.headers.get("content-disposition")).toBe(
      `attachment; filename="incident-${id.slice(0, 8)}-iocs.csv"`,
    );
    const text = await csv.text();
    const lines = text.trim().split("\r\n");
    expect(lines[0]).toBe('"type","value","first_seen","last_seen","count","rules","incident_id"');
    expect(lines[1]).toMatch(/^"ip","203\.0\.113\.77",/);
    expect(text).toContain('"asn","AS64500"');
    expect(text).toContain('"user_agent","\'=HYPERLINK(""https://evil.example"")"');
    expect(text).toContain('"path","/admin"');
    // A path counts only from events where a rule fired: one of the two /login hits.
    expect(text).toMatch(/"path","\/login","[^"]+","[^"]+","1","AUTH-002"/);
    expect(text).not.toContain("198.51.100.1");

    const json = await call(`${base}?format=json`, { jar: o.jar });
    const body = (await json.json()) as {
      incident: { id: string };
      indicators: { type: string; value: string; count: number }[];
    };
    expect(body.incident.id).toBe(id);
    expect(body.indicators[0]).toMatchObject({ type: "ip", value: "203.0.113.77" });

    expect((await call(`${base}?format=xml`, { jar: o.jar })).status).toBe(400);
    const audit = await sqlAll<{ action: string }>(
      "SELECT action FROM audit_log WHERE org_id = ? AND action = 'incident.export'",
      o.orgId,
    );
    expect(audit).toHaveLength(2);
  });

  test("unknown incidents are 404", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const res = await call(`/api/orgs/${o.orgId}/sites/${siteId}/incidents/${newId()}/iocs`, {
      jar: o.jar,
    });
    expect(res.status).toBe(404);
  });
});

describe("allow and block lists", () => {
  test("you can't block the network you're using", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const base = `/api/orgs/${o.orgId}/sites/${siteId}/lists`;
    const add = (body: unknown) =>
      call(base, {
        jar: o.jar,
        csrf: o.csrf,
        body,
        headers: { "cf-connecting-ip": "198.51.100.200" },
      });
    const own = await add({ kind: "block", match: "ip", value: "198.51.100.200" });
    expect(own.status).toBe(409);
    expect(((await own.json()) as { code: string }).code).toBe("self_block");
    expect((await add({ kind: "block", match: "cidr", value: "198.51.100.0/24" })).status).toBe(
      409,
    );
    expect((await add({ kind: "allow", match: "ip", value: "198.51.100.200" })).status).toBe(201);
    expect((await add({ kind: "block", match: "ip", value: "198.51.100.201" })).status).toBe(201);
    // The same entry a second time is refused as a duplicate; the other kind is fine.
    const dup = await add({ kind: "block", match: "ip", value: "198.51.100.201" });
    expect(dup.status).toBe(409);
    expect(((await dup.json()) as { code: string }).code).toBe("duplicate");
    expect((await add({ kind: "allow", match: "ip", value: "198.51.100.201" })).status).toBe(201);
  });

  test("validated values, expiry, removal, audit", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const base = `/api/orgs/${o.orgId}/sites/${siteId}/lists`;
    const add = (body: unknown) => call(base, { jar: o.jar, csrf: o.csrf, body });
    expect(
      (await add({ kind: "block", match: "cidr", value: "203.0.113.0/24", expires: "24h" })).status,
    ).toBe(201);
    expect((await add({ kind: "allow", match: "country", value: "gb" })).status).toBe(201);
    const bad = await add({ kind: "block", match: "ip", value: "999.1.1.1" });
    expect(bad.status).toBe(400);
    expect(await bad.json()).toMatchObject({ error: "That isn't a valid ip" });
    expect((await add({ kind: "block", match: "regex", value: ".*" })).status).toBe(400);
    const { entries } = (await (await call(base, { jar: o.jar })).json()) as {
      entries: { id: string; value: string; expiresAt: number | null }[];
    };
    expect(entries.map((e) => e.value).sort()).toEqual(["203.0.113.0/24", "GB"]);
    expect(entries.find((e) => e.value === "GB")?.expiresAt).toBeNull();
    const target = entries[0]?.id ?? "";
    expect(
      (await call(`${base}/${target}`, { method: "DELETE", jar: o.jar, csrf: o.csrf })).status,
    ).toBe(204);
    expect(
      (await call(`${base}/${target}`, { method: "DELETE", jar: o.jar, csrf: o.csrf })).status,
    ).toBe(404);
  });

  test("expired entries are hidden", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const scope = await createDb(env).forOrg(o.orgId).forSite(siteId);
    await scope.insert(schema.lists, {
      id: newId(),
      kind: "block",
      match: "ip",
      value: "203.0.113.1",
      expiresAt: Date.now() - 1,
    });
    const res = await call(`/api/orgs/${o.orgId}/sites/${siteId}/lists`, { jar: o.jar });
    expect(await res.json()).toEqual({ entries: [] });
  });
});

describe("rule tuning", () => {
  test("catalogue with overrides; tune, disable and validate", async () => {
    const o = await owner();
    const siteId = await addSite(o);
    const base = `/api/orgs/${o.orgId}/sites/${siteId}/rules`;
    const list = async () =>
      (
        (await (await call(base, { jar: o.jar })).json()) as {
          rules: { id: string; enabled: boolean; params: Record<string, number> }[];
        }
      ).rules;
    expect(await list()).toHaveLength(31);
    expect((await list()).find((r) => r.id === "AUTH-001")).toMatchObject({
      enabled: true,
      params: { count: 10 },
    });

    const put = (id: string, body: unknown) =>
      call(`${base}/${id}`, { method: "PUT", jar: o.jar, csrf: o.csrf, body });
    expect((await put("AUTH-001", { enabled: true, params: { count: 20 } })).status).toBe(200);
    expect((await put("AUTH-001", { enabled: false, params: { count: 25 } })).status).toBe(200);
    expect((await list()).find((r) => r.id === "AUTH-001")).toMatchObject({
      enabled: false,
      params: { count: 25, windowMinutes: 10 },
    });
    const unknown = await put("AUTH-001", { enabled: true, params: { speed: 5 } });
    expect(await unknown.json()).toMatchObject({ error: "AUTH-001 has no setting called speed" });
    expect((await put("NOPE-1", { enabled: true })).status).toBe(404);
    expect((await put("INT-001", { enabled: false })).status).toBe(404);
    expect((await put("AUTH-001", { enabled: true, params: { count: 0 } })).status).toBe(400);
  });
});
