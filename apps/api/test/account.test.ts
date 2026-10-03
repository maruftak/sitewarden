import { describe, expect, test } from "vitest";
import {
  BACKUP_CODE_BITS,
  generateBackupCodes,
  hashBackupCode,
  normalizeBackupCode,
} from "../src/lib/backup-codes.ts";
import {
  addPasskeyRow,
  ageMfa,
  call,
  enableTotp,
  type Jar,
  makeBackupCodes,
  me,
  net,
  owner,
  signIn,
  sql,
  sqlAll,
} from "./harness.ts";

const CODE = /^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$/;

async function recover(jar: Jar, code: string, ip?: string): Promise<Response> {
  const { csrfToken } = await me(jar);
  return call("/api/account/recover", {
    jar,
    csrf: csrfToken,
    body: { code },
    headers: ip ? { "cf-connecting-ip": ip } : {},
  });
}

/** A user with TOTP and backup codes, signed in again on a fresh, MFA-pending session. */
async function pendingUserWithCodes() {
  const first = await signIn();
  const totp = await enableTotp(first.jar);
  const codes = await makeBackupCodes(first.jar);
  const { jar } = await signIn(first.email);
  return { jar, email: first.email, codes, totp, firstJar: first.jar };
}

describe("backup code format", () => {
  test("10 distinct codes, about 50 bits each", () => {
    const codes = generateBackupCodes();
    expect(codes).toHaveLength(10);
    expect(new Set(codes).size).toBe(10);
    for (const c of codes) expect(c).toMatch(CODE);
    expect(BACKUP_CODE_BITS).toBe(50);
  });

  test("normalisation forgives case, spaces, dashes and look-alikes", () => {
    expect(normalizeBackupCode(" abcde-fgh1k ")).toBe("ABCDEFGH1K");
    expect(normalizeBackupCode("o0iL1 23456")).toBe("0011123456");
    expect(normalizeBackupCode("ABCDE")).toBeNull();
    expect(normalizeBackupCode("ABCDE-FGHU1")).toBeNull();
  });

  test("hashes are HMAC-SHA-256, bound to the user and the server secret", async () => {
    const secret = "s".repeat(32);
    const a = await hashBackupCode(secret, "user-a", "ABCDEFGH1K");
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await hashBackupCode(secret, "user-a", "ABCDEFGH1K")).toBe(a);
    expect(await hashBackupCode(secret, "user-b", "ABCDEFGH1K")).not.toBe(a);
    expect(await hashBackupCode("t".repeat(32), "user-a", "ABCDEFGH1K")).not.toBe(a);
  });
});

describe("making backup codes", () => {
  test("needs a second factor first", async () => {
    const { jar } = await signIn();
    const { csrfToken } = await me(jar);
    const res = await call("/api/account/backup-codes", { jar, csrf: csrfToken, body: {} });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: "no_factor" });
  });

  test("returns 10 codes once and stores only hashes", async () => {
    const { jar } = await signIn();
    await enableTotp(jar);
    const codes = await makeBackupCodes(jar);
    expect(codes).toHaveLength(10);
    const { user, mfa } = await me(jar);
    expect(mfa.backupCodesLeft).toBe(10);
    const rows = await sqlAll<{ code_hash: string; used_at: number | null }>(
      "SELECT code_hash, used_at FROM backup_codes WHERE user_id = ?",
      user.id,
    );
    expect(rows).toHaveLength(10);
    const stored = JSON.stringify(rows);
    for (const c of codes) {
      expect(stored).not.toContain(c);
      expect(stored).not.toContain(c.replace("-", ""));
    }
    expect(rows.every((r) => /^[A-Za-z0-9_-]{43}$/.test(r.code_hash) && r.used_at === null)).toBe(
      true,
    );
  });

  test("Better Auth's own backup codes are switched off", async () => {
    const { jar } = await signIn();
    const res = await call("/api/auth/two-factor/enable", { jar, body: {} });
    expect(((await res.json()) as { backupCodes: string[] }).backupCodes).toEqual([]);
    for (const path of ["verify-backup-code", "generate-backup-codes", "view-backup-codes"]) {
      const blocked = await call(`/api/auth/two-factor/${path}`, { jar, body: { code: "x" } });
      expect(blocked.status).toBe(404);
    }
  });

  test("regenerating replaces the whole set", async () => {
    const { jar, codes, firstJar } = await pendingUserWithCodes();
    const fresh = await makeBackupCodes(firstJar);
    expect(fresh.some((c) => codes.includes(c))).toBe(false);
    const old = await recover(jar, codes[0] ?? "");
    expect(old.status).toBe(400);
    expect((await recover(jar, fresh[0] ?? "")).status).toBe(200);
  });

  test("needs a second factor in the last 15 minutes", async () => {
    const { jar } = await signIn();
    await enableTotp(jar);
    await ageMfa(jar, 16);
    const { csrfToken } = await me(jar);
    const res = await call("/api/account/backup-codes", { jar, csrf: csrfToken, body: {} });
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "reauth_required" });
  });

  test("an MFA-pending session cannot make codes", async () => {
    const { jar } = await pendingUserWithCodes();
    const { csrfToken } = await me(jar);
    const res = await call("/api/account/backup-codes", { jar, csrf: csrfToken, body: {} });
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "mfa_required" });
  });

  test("needs the CSRF token", async () => {
    const { jar } = await signIn();
    await enableTotp(jar);
    const res = await call("/api/account/backup-codes", { jar, body: {} });
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "bad_csrf" });
  });
});

describe("recovery with a backup code", () => {
  test("verifies the session, burns the code, audits and notifies the user when alone", async () => {
    const first = await owner("Solo Ltd");
    const codes = await makeBackupCodes(first.jar);
    const { email } = await me(first.jar).then((m) => m.user);
    const { jar } = await signIn(email);
    expect((await me(jar)).mfa.verified).toBe(false);
    const mailBefore = net.mail.length;

    const res = await recover(jar, (codes[3] ?? "").toLowerCase());
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      ok: true,
      backupCodesLeft: 9,
      next: "/recover/new-factor",
    });
    const after = await me(jar);
    expect(after.mfa.verified).toBe(true);
    expect(after.memberships.map((m) => m.orgId)).toEqual([first.orgId]);

    const mail = net.mail.slice(mailBefore);
    expect(mail.map((m) => m.to)).toEqual([email]);
    expect(mail[0]?.subject).toBe("You used a backup code to sign in");

    const audit = await sqlAll<{ action: string; actor_id: string; org_id: string }>(
      "SELECT action, actor_id, org_id FROM audit_log WHERE action = 'account.recovery.backup_code' AND actor_id = ?",
      after.user.id,
    );
    expect(audit).toEqual([
      { action: "account.recovery.backup_code", actor_id: after.user.id, org_id: first.orgId },
    ]);

    const again = await signIn(email);
    expect((await recover(again.jar, codes[3] ?? "")).status).toBe(400);
  });

  test("emails every other owner of each workspace, not the user or non-owners", async () => {
    const a = await owner("Shared");
    const b = await owner("Other");
    const c = await owner("Third");
    const aUser = (await me(a.jar)).user;
    const bUser = (await me(b.jar)).user;
    const cUser = (await me(c.jar)).user;
    // b co-owns a's workspace; a is a viewer in c's workspace; c is an admin of a's.
    await sql(
      "INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'owner')",
      a.orgId,
      bUser.id,
    );
    await sql(
      "INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'viewer')",
      c.orgId,
      aUser.id,
    );
    await sql(
      "INSERT INTO memberships (org_id, user_id, role) VALUES (?, ?, 'admin')",
      a.orgId,
      cUser.id,
    );
    const codes = await makeBackupCodes(a.jar);
    const { jar } = await signIn(aUser.email);
    const mailBefore = net.mail.length;

    expect((await recover(jar, codes[0] ?? "")).status).toBe(200);
    const to = net.mail.slice(mailBefore).map((m) => m.to);
    expect(to.sort()).toEqual([bUser.email, cUser.email].sort());
    expect(net.mail.at(-1)?.text).toContain(aUser.email);

    const orgs = await sqlAll<{ org_id: string }>(
      "SELECT org_id FROM audit_log WHERE action = 'account.recovery.backup_code' AND actor_id = ?",
      aUser.id,
    );
    expect(orgs.map((o) => o.org_id).sort()).toEqual([a.orgId, c.orgId].sort());
  });

  test("a mail outage does not undo the recovery", async () => {
    const { jar, codes } = await pendingUserWithCodes();
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (input, init) =>
      new Request(input, init).url === "https://mail.test/mail"
        ? new Response(null, { status: 503 })
        : realFetch(input, init);
    try {
      expect((await recover(jar, codes[0] ?? "")).status).toBe(200);
    } finally {
      globalThis.fetch = realFetch;
    }
    expect((await me(jar)).mfa.verified).toBe(true);
  });

  test("a wrong code leaves the session pending", async () => {
    const { jar } = await pendingUserWithCodes();
    for (const code of ["AAAAA-AAAAA", "short", "UUUUU-UUUUU"]) {
      const res = await recover(jar, code);
      expect(res.status).toBe(400);
      expect(await res.json()).toMatchObject({ code: "invalid_code" });
    }
    expect((await me(jar)).mfa.verified).toBe(false);
  });

  test("rejects junk input", async () => {
    const { jar } = await pendingUserWithCodes();
    const { csrfToken } = await me(jar);
    const res = await call("/api/account/recover", {
      jar,
      csrf: csrfToken,
      body: { code: "x".repeat(41) },
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: "invalid_input" });
  });

  test("is only for sessions waiting on a second factor", async () => {
    const { codes, firstJar } = await pendingUserWithCodes();
    const res = await recover(firstJar, codes[0] ?? "");
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ code: "not_pending" });

    const { jar } = await signIn();
    expect((await recover(jar, "AAAAA-AAAAA")).status).toBe(400);
  });

  test("is rate limited per user", async () => {
    const { jar, codes } = await pendingUserWithCodes();
    for (let i = 0; i < 5; i++) await recover(jar, "AAAAA-AAAAA", `203.0.113.${i + 10}`);
    const res = await recover(jar, codes[0] ?? "", "203.0.113.99");
    expect(res.status).toBe(429);
    expect(res.headers.get("retry-after")).toBeTruthy();
    expect((await me(jar)).mfa.verified).toBe(false);
  });

  test("anonymous callers get 401", async () => {
    expect((await call("/api/account/recover", { body: { code: "x" } })).status).toBe(401);
  });

  test("then lets the user replace the lost authenticator", async () => {
    const { jar, codes } = await pendingUserWithCodes();
    expect((await recover(jar, codes[0] ?? "")).status).toBe(200);
    const disable = await call("/api/auth/two-factor/disable", { jar, body: {} });
    expect(disable.status).toBe(200);
    const fresh = await enableTotp(jar);
    expect(fresh()).toMatch(/^\d{6}$/);
    const state = await me(jar);
    expect(state.mfa).toMatchObject({ enrolled: true, verified: true, totp: true });
    expect((await makeBackupCodes(jar)).length).toBe(10);
  });
});

describe("MFA-pending sessions", () => {
  test("cannot enrol a new factor to skip step-up", async () => {
    const first = await signIn();
    const { user } = await me(first.jar);
    await addPasskeyRow(user.id);
    const { jar } = await signIn(first.email);
    expect((await me(jar)).mfa).toMatchObject({ enrolled: true, verified: false });

    for (const [path, method] of [
      ["/api/auth/two-factor/enable", "POST"],
      ["/api/auth/passkey/generate-register-options", "GET"],
      ["/api/auth/passkey/verify-registration", "POST"],
      ["/api/auth/passkey/list-user-passkeys", "GET"],
      ["/api/auth/update-user", "POST"],
    ] as const) {
      const res = await call(path, { jar, method, body: method === "POST" ? {} : undefined });
      expect([path, res.status]).toEqual([path, 403]);
    }
    expect((await me(jar)).mfa.verified).toBe(false);
  });

  test("can still finish step-up, read its session and sign out", async () => {
    const first = await signIn();
    const totp = await enableTotp(first.jar);
    const { jar } = await signIn(first.email);
    expect((await call("/api/auth/get-session", { jar })).status).toBe(200);
    expect((await call("/api/auth/passkey/generate-authenticate-options", { jar })).status).toBe(
      200,
    );
    expect(
      (await call("/api/auth/two-factor/verify-totp", { jar, body: { code: totp() } })).status,
    ).toBe(200);
    expect((await call("/api/auth/sign-out", { jar, body: {} })).status).toBe(200);
    expect((await call("/api/session", { jar })).status).toBe(401);
  });

  test("blocked Better Auth endpoints are 404 for everyone", async () => {
    const { jar } = await signIn();
    for (const p of ["get-totp-uri", "send-otp", "verify-otp"]) {
      expect((await call(`/api/auth/two-factor/${p}`, { jar, body: {} })).status).toBe(404);
    }
  });
});

describe("session rotation", () => {
  test("disabling TOTP keeps the session verified for a passkey user", async () => {
    const { jar } = await signIn();
    const { user } = await me(jar);
    await enableTotp(jar);
    await addPasskeyRow(user.id);
    const before = jar.get("__Host-sa.session_token");
    expect((await call("/api/auth/two-factor/disable", { jar, body: {} })).status).toBe(200);
    expect(jar.get("__Host-sa.session_token")).not.toBe(before);
    expect((await me(jar)).mfa).toMatchObject({ enrolled: true, verified: true, totp: false });
  });

  test("an unverified session stays unverified after rotation", async () => {
    const first = await signIn();
    const totp = await enableTotp(first.jar);
    const { jar } = await signIn(first.email);
    await call("/api/auth/two-factor/verify-totp", { jar, body: { code: "000000" } });
    expect((await me(jar)).mfa.verified).toBe(false);
    expect(totp()).toMatch(/^\d{6}$/);
  });
});

describe("add-a-passkey prompt", () => {
  test("shows once per session after a sign-in without a passkey", async () => {
    const { jar, email } = await signIn();
    const first = await me(jar);
    expect(first.passkeyPrompt).toBe(true);

    expect((await call("/api/session/passkey-prompt", { jar, body: {} })).status).toBe(403);
    const skip = await call("/api/session/passkey-prompt", {
      jar,
      csrf: first.csrfToken,
      body: {},
    });
    expect(skip.status).toBe(204);
    expect((await me(jar)).passkeyPrompt).toBe(false);

    const next = await signIn(email);
    expect((await me(next.jar)).passkeyPrompt).toBe(true);
  });

  test("waits until step-up is done, and survives TOTP rotation once skipped", async () => {
    const first = await signIn();
    const totp = await enableTotp(first.jar);
    const { jar } = await signIn(first.email);
    expect((await me(jar)).passkeyPrompt).toBe(false);
    await call("/api/auth/two-factor/verify-totp", { jar, body: { code: totp() } });
    const state = await me(jar);
    expect(state.passkeyPrompt).toBe(true);
    await call("/api/session/passkey-prompt", { jar, csrf: state.csrfToken, body: {} });
    await call("/api/auth/two-factor/disable", { jar, body: {} });
    expect((await me(jar)).passkeyPrompt).toBe(false);
  });
});
