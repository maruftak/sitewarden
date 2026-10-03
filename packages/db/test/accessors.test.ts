import { env } from "cloudflare:test";
import { expect, test } from "vitest";
import { newId } from "@soc/shared";
import { createDb } from "../src/index.ts";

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
