import { env } from "cloudflare:test";
import { expect, test } from "vitest";
import { newId } from "@soc/shared";
import { createDb, schema } from "../src/index.ts";

const db = () => createDb(env);

async function user(totp = false): Promise<string> {
  const id = newId();
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO users (id, name, email, email_verified, two_factor_enabled, created_at, updated_at) VALUES (?, '', ?, 1, ?, ?, ?)",
  )
    .bind(id, `${id}@example.com`, totp ? 1 : 0, now, now)
    .run();
  return id;
}

test("memberships lists every org of the user with names and roles, sorted", async () => {
  const u = await user();
  const b = await db().organizations.create("Bravo", u);
  const a = await db().organizations.create("Alpha", newId());
  await env.DB.prepare("INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'viewer')")
    .bind(a, u)
    .run();
  expect(await db().users.memberships(u)).toEqual([
    { orgId: a, orgName: "Alpha", role: "viewer" },
    { orgId: b, orgName: "Bravo", role: "owner" },
  ]);
});

test("hasStrongFactor: none, TOTP, passkey", async () => {
  const none = await user();
  const totp = await user(true);
  const pk = await user();
  await env.DB.prepare(
    "INSERT INTO passkeys (id, public_key, user_id, credential_id, counter, device_type, backed_up) VALUES (?, 'k', ?, 'c', 0, 'singleDevice', 0)",
  )
    .bind(newId(), pk)
    .run();
  expect(await db().users.hasStrongFactor(none)).toBe(false);
  expect(await db().users.hasStrongFactor(totp)).toBe(true);
  expect(await db().users.hasStrongFactor(pk)).toBe(true);
});

test("markSessionMfaVerified stamps only that session", async () => {
  const u = await user();
  const [s1, s2] = [newId(), newId()];
  const now = Date.now();
  for (const s of [s1, s2]) {
    await env.DB.prepare(
      "INSERT INTO sessions (id, token, user_id, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
      .bind(s, s, u, now + 1e6, now, now)
      .run();
  }
  await db().users.markSessionMfaVerified(s1);
  const rows = await env.DB.prepare("SELECT id, mfa_verified_at FROM sessions WHERE user_id = ?")
    .bind(u)
    .all<{
      id: string;
      mfa_verified_at: number | null;
    }>();
  const byId = Object.fromEntries(rows.results.map((r) => [r.id, r.mfa_verified_at]));
  expect(byId[s1]).toBeTypeOf("number");
  expect(byId[s2]).toBeNull();
});

test("organizations.get returns null for an unknown org", async () => {
  expect(await db().organizations.get(newId())).toBeNull();
});

test("ipReputation.get reads platform intel", async () => {
  await env.DB.prepare(
    "INSERT INTO ip_reputation (ip_or_cidr, score, last_seen) VALUES ('203.0.113.7', 80, 1)",
  ).run();
  expect(await db().ipReputation.get("203.0.113.7")).toMatchObject({ score: 80, categories: [] });
  expect(await db().ipReputation.get("198.51.100.1")).toBeNull();
});

async function session(userId: string): Promise<string> {
  const id = newId();
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO sessions (id, token, user_id, expires_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
  )
    .bind(id, id, userId, now + 1e6, now, now)
    .run();
  return id;
}

async function sessionRow(id: string) {
  return env.DB.prepare("SELECT mfa_verified_at, passkey_prompt_at FROM sessions WHERE id = ?")
    .bind(id)
    .first<{ mfa_verified_at: number | null; passkey_prompt_at: number | null }>();
}

test("markSessionMfaVerified keeps an earlier proof time when carried across rotation", async () => {
  const s = await session(await user());
  await db().users.markSessionMfaVerified(s, new Date(1_000));
  expect((await sessionRow(s))?.mfa_verified_at).toBe(1_000);
});

test("markPasskeyPrompted stamps the session", async () => {
  const s = await session(await user());
  expect((await sessionRow(s))?.passkey_prompt_at).toBeNull();
  await db().users.markPasskeyPrompted(s);
  expect((await sessionRow(s))?.passkey_prompt_at).toBeTypeOf("number");
  await db().users.markPasskeyPrompted(s, new Date(2_000));
  expect((await sessionRow(s))?.passkey_prompt_at).toBe(2_000);
});

test("factors counts TOTP, passkeys and unused backup codes", async () => {
  const u = await user(true);
  expect(await db().users.factors(u)).toEqual({ totp: true, passkeys: 0, backupCodesLeft: 0 });
  await db().users.replaceBackupCodes(u, ["a", "b", "c"]);
  await db().users.consumeBackupCode(u, "a");
  expect(await db().users.factors(u)).toEqual({ totp: true, passkeys: 0, backupCodesLeft: 2 });
  expect((await db().users.factors(newId())).totp).toBe(false);
});

test("backup codes: one use each, scoped to the user, replaced as a set", async () => {
  const [a, b] = [await user(), await user()];
  await db().users.replaceBackupCodes(a, ["h1", "h2"]);
  expect(await db().users.consumeBackupCode(b, "h1")).toBe(false);
  expect(await db().users.consumeBackupCode(a, "h1")).toBe(true);
  expect(await db().users.consumeBackupCode(a, "h1")).toBe(false);
  expect(await db().users.consumeBackupCode(a, "nope")).toBe(false);

  await db().users.replaceBackupCodes(a, ["h3"]);
  expect(await db().users.consumeBackupCode(a, "h2")).toBe(false);
  expect(await db().users.consumeBackupCode(a, "h3")).toBe(true);

  await db().users.replaceBackupCodes(a, []);
  expect((await db().users.factors(a)).backupCodesLeft).toBe(0);
});

test("otherOwnerEmails: other owners of the user's orgs, never outsiders", async () => {
  const me = await user();
  const coOwner = await user();
  const admin = await user();
  const stranger = await user();
  const shared = await db().organizations.create("Shared", me);
  const theirs = await db().organizations.create("Theirs", coOwner);
  await db().organizations.create("Solo", me);
  await db().organizations.create("Elsewhere", stranger);
  const add = (org: string, u: string, role: string) =>
    env.DB.prepare("INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, ?)")
      .bind(org, u, role)
      .run();
  await add(shared, coOwner, "owner");
  await add(shared, admin, "admin");
  await add(theirs, me, "viewer");

  expect(await db().users.otherOwnerEmails(me)).toEqual([`${coOwner}@example.com`]);

  const alone = await user();
  await db().organizations.create("Alone", alone);
  expect(await db().users.otherOwnerEmails(alone)).toEqual([]);
});

test("auditAccountEvent writes one entry per org of the user, in batches", async () => {
  const me = await user();
  const stranger = await db().organizations.create("Not mine", await user());
  const mine: string[] = [];
  for (let i = 0; i < 30; i++) mine.push(await db().organizations.create(`Org ${i}`, me));

  const n = await db().users.auditAccountEvent(me, { action: "account.test", ip: "198.51.100.9" });
  expect(n).toBe(30);
  const rows = await env.DB.prepare(
    "SELECT org_id, actor_id, target, ip FROM audit_log WHERE action = 'account.test'",
  ).all<{ org_id: string; actor_id: string; target: string; ip: string }>();
  expect(rows.results.map((r) => r.org_id).sort()).toEqual(mine.sort());
  expect(rows.results.map((r) => r.org_id)).not.toContain(stranger);
  expect(rows.results.every((r) => r.actor_id === me && r.target === me)).toBe(true);

  expect(await db().users.auditAccountEvent(await user(), { action: "x", ip: null })).toBe(0);
});

test("ingest.siteByPublicKey resolves the key's own site only", async () => {
  const orgId = await db().organizations.create("Ingest", newId());
  const siteId = newId();
  const pk = `pk_live_${siteId.replace(/-/g, "").slice(-24)}`;
  await env.DB.prepare(
    "INSERT INTO sites (id, org_id, domain_ascii, domain_display, public_key, secret_key_hash, verify_token, verified_at) VALUES (?, ?, 'shop.example', 'shop.example', ?, 'h', 't', NULL)",
  )
    .bind(siteId, orgId, pk)
    .run();
  expect(await db().ingest.siteByPublicKey(pk)).toEqual({
    orgId,
    siteId,
    domainAscii: "shop.example",
    secretKeyHash: "h",
    verified: false,
  });
  await env.DB.prepare("UPDATE sites SET verified_at = 1 WHERE id = ?").bind(siteId).run();
  expect((await db().ingest.siteByPublicKey(pk))?.verified).toBe(true);
  expect(await db().ingest.siteByPublicKey(`pk_live_${"0".repeat(24)}`)).toBeNull();
});

test("security_events is a WITHOUT ROWID table keyed by org, site, time and id", async () => {
  const row = await env.DB.prepare(
    "SELECT sql FROM sqlite_master WHERE name = 'security_events'",
  ).first<{ sql: string }>();
  expect(row?.sql).toMatch(/PRIMARY KEY\(`org_id`, `site_id`, `ts`, `id`\)\s*\) WITHOUT ROWID/);
  const indexes = await env.DB.prepare(
    "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'security_events'",
  ).all();
  expect(indexes.results).toEqual([]);
});

test("many rows insert in chunks under the bind-parameter limit, all in scope", async () => {
  const orgId = await db().organizations.create("Bulk", newId());
  const siteId = newId();
  await env.DB.prepare(
    "INSERT INTO sites (id, org_id, domain_ascii, domain_display, public_key, secret_key_hash, verify_token) VALUES (?, ?, 'bulk.example', 'bulk.example', ?, 'h', 't')",
  )
    .bind(siteId, orgId, `pk_live_${siteId.replace(/-/g, "").slice(-24)}`)
    .run();
  const scope = await db().forOrg(orgId).forSite(siteId);
  const rows = Array.from({ length: 50 }, (_, i) => ({
    id: newId(),
    ts: 1_000 + i,
    source: "edge" as const,
    type: "request",
    severity: "high" as const,
    ip: "203.0.113.7",
    path: `/p${i}`,
    ruleIds: ["WEB-001"],
  }));
  const { schema } = await import("../src/index.ts");
  await scope.insert(schema.securityEvents, rows);
  expect(await scope.count(schema.securityEvents)).toBe(50);
  await scope.insert(schema.securityEvents, []);
  expect(await scope.count(schema.securityEvents)).toBe(50);
});

test("ipReputation.record counts sites, merges categories and restarts after a week", async () => {
  const r = db().ipReputation;
  const ip = "198.51.100.250";
  const t = 1_800_000_000_000;
  expect(await r.record(ip, ["brute_force"], true, t)).toMatchObject({
    score: 25,
    seenOnSitesCount: 1,
  });
  // The same site again: worth noting, but not another site.
  expect(await r.record(ip, ["sqli"], false, t + 500)).toMatchObject({
    score: 25,
    seenOnSitesCount: 1,
  });
  await r.record(ip, ["sqli"], true, t + 1000);
  const third = await r.record(ip, ["sqli"], true, t + 2000);
  expect(third).toMatchObject({
    score: 75,
    seenOnSitesCount: 3,
    categories: ["brute_force", "sqli"],
  });
  expect(await r.get(ip)).toMatchObject({ score: 75 });
  expect(await r.record(ip, ["scan"], false, t + 8 * 86_400_000)).toMatchObject({
    score: 25,
    seenOnSitesCount: 1,
    categories: ["scan"],
  });
});

test("groupCount groups inside the scope only", async () => {
  const { schema } = await import("../src/index.ts");
  const { sql } = await import("drizzle-orm");
  const mk = async () => {
    const orgId = await db().organizations.create("G", newId());
    const siteId = newId();
    await env.DB.prepare(
      "INSERT INTO sites (id, org_id, domain_ascii, domain_display, public_key, secret_key_hash, verify_token) VALUES (?, ?, ?, ?, ?, 'h', 't')",
    )
      .bind(
        siteId,
        orgId,
        `${siteId}.example`,
        `${siteId}.example`,
        `pk_live_${siteId.replace(/-/g, "").slice(-24)}`,
      )
      .run();
    return db().forOrg(orgId).forSite(siteId);
  };
  const a = await mk();
  const b = await mk();
  const ev = (ts: number, type: string) => ({
    id: newId(),
    ts,
    source: "sdk" as const,
    type,
    severity: "low" as const,
    ip: "x",
  });
  await a.insert(schema.securityEvents, [
    ev(1000, "auth.login.failure"),
    ev(1500, "auth.login.failure"),
    ev(5000, "auth.login.success"),
  ]);
  await b.insert(schema.securityEvents, [ev(1000, "auth.login.failure")]);
  const bucket = sql<number>`cast(${schema.securityEvents.ts} / 4000 as integer) * 4000`;
  const rows = await a.groupCount(schema.securityEvents, {
    t: bucket,
    type: schema.securityEvents.type,
  });
  expect(rows.sort((x, y) => Number(x.t) - Number(y.t))).toEqual([
    { t: 0, type: "auth.login.failure", n: 2 },
    { t: 4000, type: "auth.login.success", n: 1 },
  ]);
  const summed = await a.groupCount(
    schema.securityEvents,
    { type: schema.securityEvents.type },
    { sum: schema.securityEvents.ts, limit: 5 },
  );
  expect(summed.find((r) => r.type === "auth.login.failure")?.n).toBe(2500);
});

test("invitations.byTokenHash finds only well-formed, existing tokens", async () => {
  const orgId = await db().organizations.create("Invites", newId());
  const hash = "c".repeat(64);
  const { schema } = await import("../src/index.ts");
  await db()
    .forOrg(orgId)
    .insert(schema.invitations, {
      id: newId(),
      email: "x@example.com",
      role: "viewer",
      tokenHash: hash,
      invitedBy: newId(),
      expiresAt: Date.now() + 1000,
    });
  expect(await db().invitations.byTokenHash(hash)).toMatchObject({ orgId, role: "viewer" });
  expect(await db().invitations.byTokenHash("d".repeat(64))).toBeNull();
  expect(await db().invitations.byTokenHash("' OR 1=1 --")).toBeNull();
});

test("emailsFor and recentUserAgents", async () => {
  const a = await user();
  const b = await user();
  const emails = await db().users.emailsFor([a, b, a]);
  expect(emails.get(a)).toBe(`${a}@example.com`);
  expect(emails.size).toBe(2);
  expect((await db().users.emailsFor([])).size).toBe(0);
  // Past one statement's worth of ids, later users are still found.
  const unknown = Array.from({ length: 95 }, () => newId());
  expect((await db().users.emailsFor([...unknown, b])).get(b)).toBe(`${b}@example.com`);
  const now = Date.now();
  const mk = async (id: string, ua: string, created: number) =>
    env.DB.prepare(
      "INSERT INTO sessions (id, token, user_id, expires_at, created_at, updated_at, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(id, id, a, now + 1e6, created, created, ua)
      .run();
  const [s1, s2, s3] = [newId(), newId(), newId()];
  await mk(s1, "Chrome", now - 1000);
  await mk(s2, "Firefox", now - 100 * 86_400_000);
  await mk(s3, "Safari", now);
  expect(await db().users.recentUserAgents(a, s3, now - 90 * 86_400_000)).toEqual(["Chrome"]);
});

test("memberIps lists where this org's members signed in from, recently, and nobody else's", async () => {
  const a = await user();
  const b = await user();
  const orgA = await db().organizations.create("A", a);
  await db().organizations.create("B", b);
  const now = Date.now();
  const mk = (userId: string, ip: string | null, updated: number) =>
    env.DB.prepare(
      "INSERT INTO sessions (id, token, user_id, expires_at, created_at, updated_at, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(newId(), newId(), userId, now + 1e6, updated, updated, ip)
      .run();
  await mk(a, "203.0.113.10", now);
  await mk(a, "203.0.113.10", now - 1000);
  await mk(a, "2001:DB8::1", now);
  await mk(a, null, now);
  await mk(a, "203.0.113.11", now - 40 * 86_400_000);
  await mk(b, "198.51.100.99", now);
  const ips = await db().organizations.memberIps(orgA, now - 30 * 86_400_000);
  expect(ips.sort()).toEqual(["2001:db8::1", "203.0.113.10"]);
  await expect(db().organizations.memberIps("x", 0)).rejects.toThrow("Invalid org id");
});

test("workspace settings, deletion, and the account export and deletion", async () => {
  const u = await user(true);
  const orgId = await db().organizations.create("Before", u);
  await db().organizations.update(orgId, { name: "After", weeklyReport: false });
  await db().organizations.update(orgId, {});
  expect(await db().organizations.get(orgId)).toMatchObject({ name: "After", weeklyReport: false });

  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO sessions (id, token, user_id, expires_at, created_at, updated_at, ip_address, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(newId(), newId(), u, now + 1e6, now, now, "203.0.113.4", "Firefox")
    .run();
  const data = await db().users.exportData(u);
  expect(data).toMatchObject({
    user: { id: u, email: `${u}@example.com`, emailVerified: true },
    memberships: [{ orgId, orgName: "After", role: "owner" }],
    sessions: [{ ipAddress: "203.0.113.4", userAgent: "Firefox" }],
    passkeys: [],
    twoFactorEnabled: true,
  });
  await expect(db().users.exportData(newId())).rejects.toThrow("Unknown user");

  await db().organizations.markDeleted(orgId, now);
  expect(await db().organizations.get(orgId)).toMatchObject({ deletedAt: now });
  expect(await db().users.memberships(u)).toEqual([]);
  await expect(db().organizations.markDeleted("x", now)).rejects.toThrow("Invalid org id");
  await expect(db().organizations.update("x", { name: "y" })).rejects.toThrow("Invalid org id");

  await db().users.deleteAccount(u);
  const left = await env.DB.prepare("SELECT count(*) AS n FROM sessions WHERE user_id = ?")
    .bind(u)
    .first<{ n: number }>();
  expect(left?.n).toBe(0);
});

test("groupSum adds several columns per group, only inside the scope", async () => {
  const a = await db().organizations.create("A", newId());
  const b = await db().organizations.create("B", newId());
  const siteA = newId();
  const now = 3_600_000 * 1000;
  for (const [org, site, pv] of [
    [a, siteA, 5],
    [a, siteA, 7],
    [b, siteA, 100],
  ] as const) {
    await env.DB.prepare(
      "INSERT INTO rollups_hourly (org_id, site_id, hour, pageviews, visitors) VALUES (?, ?, ?, ?, 2)",
    )
      .bind(org, site, now + pv * 3_600_000, pv)
      .run();
  }
  const rows = await db()
    .forOrg(a)
    .groupSum(
      schema.rollupsHourly,
      { site: schema.rollupsHourly.siteId },
      { pageviews: schema.rollupsHourly.pageviews, visitors: schema.rollupsHourly.visitors },
    );
  expect(rows).toEqual([{ site: siteA, pageviews: 12, visitors: 4 }]);
});
