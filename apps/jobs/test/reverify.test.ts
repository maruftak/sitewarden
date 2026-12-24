import { env } from "cloudflare:test";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { createDb } from "@soc/db";
import { newId, VERIFY_NAME, VERIFY_PATH } from "@soc/shared";
import { JOBS } from "../src/index.ts";
import {
  MAX_VERIFY_FAILURES,
  REVERIFY_BATCH,
  reverifySites,
  TRANSIENT_RETRY_MS,
} from "../src/jobs/reverify.ts";

const WEEK = 7 * 86_400_000;
let txt: Record<string, string[]> = {};
/** Domains that answer the ownership file with this token. */
let files: Record<string, string> = {};
let mail: { to: string; subject: string; text: string }[] = [];

beforeEach(() => {
  txt = {};
  files = {};
  mail = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input.toString());
    if (url.hostname === "mail.test") {
      mail.push(JSON.parse(String(init?.body)) as (typeof mail)[number]);
      return new Response(null, { status: 202 });
    }
    if (files[url.hostname])
      return url.pathname === VERIFY_PATH
        ? new Response(files[url.hostname])
        : new Response("<html></html>");
    const name = url.searchParams.get("name") ?? "";
    if (files[name] && url.searchParams.get("type") === "A")
      return Response.json({ Status: 0, Answer: [{ name, type: 1, data: "93.184.215.14" }] });
    const records = txt[name];
    if (!records) return Response.json({ Status: 3 });
    return Response.json({
      Status: 0,
      Answer: records.map((data) => ({ name, type: 16, data: `"${data}"` })),
    });
  });
});
afterEach(() => vi.restoreAllMocks());

async function seedSite(opts: { checkedAt: number | null; failures?: number; verified?: boolean }) {
  const db = createDb(env);
  const orgId = await db.organizations.create("Org", newId());
  const id = newId();
  const domain = `${id.slice(-8)}.example.com`;
  const token = newId().slice(-12);
  await env.DB.prepare(
    `INSERT INTO sites (id, org_id, domain_ascii, domain_display, public_key, secret_key_hash, verify_token,
       verified_at, verify_method, verify_checked_at, verify_failures)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'dns', ?, ?)`,
  )
    .bind(
      id,
      orgId,
      domain,
      domain,
      `pk_live_${id}`,
      "0".repeat(64),
      token,
      opts.verified === false ? null : 1,
      opts.checkedAt,
      opts.failures ?? 0,
    )
    .run();
  return { id, orgId, domain, token };
}

async function siteRow(id: string) {
  return env.DB.prepare(
    "SELECT verified_at, verify_checked_at, verify_failures FROM sites WHERE id = ?",
  )
    .bind(id)
    .first<{
      verified_at: number | null;
      verify_checked_at: number | null;
      verify_failures: number;
    }>();
}

async function clearDue() {
  await env.DB.prepare("UPDATE sites SET verify_checked_at = ?").bind(Date.now()).run();
}

test("the cron table schedules re-verification", () => {
  expect(Object.keys(JOBS)).toContain("23 * * * *");
});

test("a still-valid site stays verified and its check time moves on", async () => {
  await clearDue();
  const now = Date.now();
  const s = await seedSite({ checkedAt: now - WEEK - 1 });
  txt[s.domain] = [`${VERIFY_NAME}=${s.token}`];
  expect(await reverifySites(env, now)).toEqual({ checked: 1, passed: 1, lost: 0, deferred: 0 });
  expect(await siteRow(s.id)).toMatchObject({
    verified_at: 1,
    verify_checked_at: now,
    verify_failures: 0,
  });
});

test("someone who proves it another way now stays verified, by that way", async () => {
  await clearDue();
  const now = Date.now();
  const s = await seedSite({ checkedAt: now - WEEK - 1 });
  files[s.domain] = s.token;
  expect(await reverifySites(env, now)).toMatchObject({ checked: 1, passed: 1, lost: 0 });
  expect(await siteRow(s.id)).toMatchObject({ verified_at: 1, verify_failures: 0 });
  const row = await env.DB.prepare("SELECT verify_method FROM sites WHERE id = ?")
    .bind(s.id)
    .first();
  expect(row).toEqual({ verify_method: "file" });
  expect(mail).toHaveLength(0);
});

test("one failure is tolerated; the second withdraws verification and is audited", async () => {
  await clearDue();
  const now = Date.now();
  const s = await seedSite({ checkedAt: null });
  await reverifySites(env, now);
  expect(await siteRow(s.id)).toMatchObject({ verified_at: 1, verify_failures: 1 });

  await env.DB.prepare("UPDATE sites SET verify_checked_at = ? WHERE id = ?")
    .bind(now - WEEK - 1, s.id)
    .run();
  expect(await reverifySites(env, now + 1)).toMatchObject({ lost: 1 });
  expect(await siteRow(s.id)).toMatchObject({
    verified_at: null,
    verify_failures: MAX_VERIFY_FAILURES,
  });
  const audit = await env.DB.prepare("SELECT action, org_id FROM audit_log WHERE target = ?")
    .bind(s.id)
    .first();
  expect(audit).toEqual({ action: "site.verify.lost", org_id: s.orgId });
});

test("owners hear a week before monitoring stops, and again when it does", async () => {
  await clearDue();
  const now = Date.now();
  const s = await seedSite({ checkedAt: null });
  const owner = await env.DB.prepare("SELECT user_id AS id FROM memberships WHERE org_id = ?")
    .bind(s.orgId)
    .first<{ id: string }>();
  await env.DB.prepare(
    "INSERT INTO users (id, name, email, email_verified, created_at, updated_at) VALUES (?, '', ?, 1, ?, ?)",
  )
    .bind(owner?.id, `${s.id}@shop.example`, now, now)
    .run();
  await reverifySites(env, now);
  await env.DB.prepare("UPDATE sites SET verify_checked_at = ? WHERE id = ?")
    .bind(now - WEEK - 1, s.id)
    .run();
  await reverifySites(env, now + 1);
  expect(mail.map((m) => [m.to, m.subject])).toEqual([
    [`${s.id}@shop.example`, `[Monitoring] Monitoring of ${s.domain} will stop in a week`],
    [`${s.id}@shop.example`, `[Monitoring] Monitoring has stopped for ${s.domain}`],
  ]);
  expect(mail[0]?.text).toContain("The TXT record was not found");
  expect(mail[1]?.text).toContain(`/o/${s.orgId}/sites/${s.id}`);
});

test("sites checked within the week and unverified sites are skipped", async () => {
  await clearDue();
  const now = Date.now();
  await seedSite({ checkedAt: now - 1000 });
  await seedSite({ checkedAt: null, verified: false });
  expect((await reverifySites(env, now)).checked).toBe(0);
});

test("a run never exceeds the per-invocation batch", async () => {
  await clearDue();
  for (let i = 0; i < REVERIFY_BATCH + 3; i++) await seedSite({ checkedAt: null });
  expect((await reverifySites(env)).checked).toBe(REVERIFY_BATCH);
});

test("a pass after one failure resets the failure count", async () => {
  await clearDue();
  const now = Date.now();
  const s = await seedSite({ checkedAt: now - WEEK - 1, failures: 1 });
  txt[s.domain] = [`${VERIFY_NAME}=${s.token}`];
  await reverifySites(env, now);
  expect(await siteRow(s.id)).toMatchObject({ verified_at: 1, verify_failures: 0 });
});

test("never-checked sites go first, then the longest-waiting", async () => {
  await clearDue();
  const now = Date.now();
  const older = await seedSite({ checkedAt: now - 3 * WEEK });
  const newer = await seedSite({ checkedAt: now - 2 * WEEK });
  const never = await seedSite({ checkedAt: null });
  for (let i = 0; i < REVERIFY_BATCH; i++) await seedSite({ checkedAt: now - WEEK - 1 });
  await reverifySites(env, now);
  expect((await siteRow(never.id))?.verify_checked_at).toBe(now);
  expect((await siteRow(older.id))?.verify_checked_at).toBe(now);
  expect((await siteRow(newer.id))?.verify_checked_at).toBe(now);
});

test("a resolver outage is deferred: no failure counted, retried within hours", async () => {
  await clearDue();
  vi.mocked(globalThis.fetch).mockRejectedValue(new TypeError("network down"));
  const now = Date.now();
  const s = await seedSite({ checkedAt: null, failures: 1 });
  expect(await reverifySites(env, now)).toMatchObject({ checked: 1, lost: 0, deferred: 1 });
  expect(await siteRow(s.id)).toMatchObject({
    verified_at: 1,
    verify_failures: 1,
    verify_checked_at: now - WEEK + TRANSIENT_RETRY_MS,
  });
  // Not due an hour later; due again once the retry delay has passed.
  expect((await reverifySites(env, now + 3_600_000)).checked).toBe(0);
  vi.mocked(globalThis.fetch).mockRejectedValue(new TypeError("still down"));
  expect(await reverifySites(env, now + TRANSIENT_RETRY_MS + 1)).toMatchObject({ deferred: 1 });
  expect((await siteRow(s.id))?.verify_failures).toBe(1);
});

test("a domain whose own DNS fails still counts as a failed check", async () => {
  await clearDue();
  vi.mocked(globalThis.fetch).mockResolvedValue(Response.json({ Status: 2 }));
  const s = await seedSite({ checkedAt: null });
  expect(await reverifySites(env)).toMatchObject({ checked: 1, deferred: 0 });
  expect((await siteRow(s.id))?.verify_failures).toBe(1);
});
