import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, test } from "vitest";
import {
  call,
  enableTotp,
  Jar,
  me,
  net,
  requestMagicLink,
  signIn,
  sql,
  uniqueEmail,
} from "./harness.ts";
import { RateLimiter } from "../src/rate-limiter.ts";

describe("magic link sign-in", () => {
  test("signs in and sets a __Host- session cookie with no Domain", async () => {
    const { jar, email } = await signIn();
    const session = jar.raw.find((c) => c.startsWith("__Host-sa.session_token="));
    expect(session).toBeDefined();
    expect(session).toMatch(/HttpOnly/i);
    expect(session).toMatch(/Secure/i);
    expect(session).toMatch(/SameSite=Lax/i);
    expect(session).toMatch(/Path=\//);
    expect(session).not.toMatch(/Domain=/i);
    expect(jar.raw.some((c) => c.startsWith("__Secure-"))).toBe(false);
    expect((await me(jar)).user.email).toBe(email);
  });

  test("mail is plain text and holds a single-use link", async () => {
    const email = uniqueEmail();
    await requestMagicLink(email);
    const mail = net.mail.at(-1);
    expect(mail?.to).toBe(email);
    const link = mail?.text.match(/https:\/\/\S+/)?.[0] ?? "";
    expect(link.startsWith("https://app.test/api/auth/magic-link/verify?token=")).toBe(true);
    const path = new URL(link).pathname + new URL(link).search;
    const first = await call(path, { jar: new Jar() });
    expect(first.status).toBe(302);
    const jar = new Jar();
    await call(path, { jar });
    expect(jar.get("__Host-sa.session_token")).toBeUndefined();
  });

  test("Turnstile failure sends no mail", async () => {
    const before = net.mail.length;
    const res = await requestMagicLink(uniqueEmail(), "fail");
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(net.mail.length).toBe(before);
  });

  test("missing Turnstile token sends no mail", async () => {
    const before = net.mail.length;
    const res = await call("/api/auth/sign-in/magic-link", { body: { email: uniqueEmail() } });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(net.mail.length).toBe(before);
  });

  test("rate limits magic links per email", async () => {
    const email = uniqueEmail("ratelimit");
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) {
      statuses.push(
        (
          await call("/api/auth/sign-in/magic-link", {
            body: { email, callbackURL: "/" },
            headers: { "x-captcha-response": "pass", "cf-connecting-ip": `203.0.113.${i + 1}` },
          })
        ).status,
      );
    }
    expect(statuses.slice(0, 5).every((s) => s === 200)).toBe(true);
    expect(statuses[5]).toBe(429);
  });

  test("cross-site POST to auth is refused", async () => {
    const res = await call("/api/auth/sign-in/magic-link", {
      body: { email: uniqueEmail() },
      headers: { origin: "https://evil.test", "x-captcha-response": "pass" },
    });
    expect(res.status).toBe(403);
  });
});

describe("session", () => {
  test("anonymous session request is 401", async () => {
    expect((await call("/api/session")).status).toBe(401);
  });

  test("a tossed __Secure- cookie is ignored", async () => {
    const { jar } = await signIn();
    const token = jar.get("__Host-sa.session_token") ?? "";
    const tossed = new Jar();
    tossed.set("__Secure-sa.session_token", token);
    expect((await call("/api/session", { jar: tossed })).status).toBe(401);
  });

  test("sessions older than 30 days are revoked", async () => {
    const { jar } = await signIn();
    const { user } = await me(jar);
    await sql(
      "UPDATE sessions SET created_at = ? WHERE user_id = ?",
      Date.now() - 31 * 86_400_000,
      user.id,
    );
    const res = await call("/api/session", { jar });
    expect(res.status).toBe(401);
    expect(await res.json()).toMatchObject({ code: "session_expired" });
  });

  test("responses carry security headers and no-store", async () => {
    const res = await call("/api/session");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-robots-tag")).toContain("noindex");
    expect(res.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
  });
});

describe("second factor", () => {
  test("new users have no factor and are not blocked", async () => {
    const { jar } = await signIn();
    expect((await me(jar)).mfa).toMatchObject({ enrolled: false, verified: true });
  });

  test("enrolling TOTP verifies the current session", async () => {
    const { jar } = await signIn();
    await enableTotp(jar);
    expect((await me(jar)).mfa).toMatchObject({ enrolled: true, verified: true });
  });

  test("a later magic-link sign-in must step up with TOTP", async () => {
    const first = await signIn();
    const totp = await enableTotp(first.jar);
    const { jar } = await signIn(first.email);
    const pending = await me(jar);
    expect(pending.mfa).toMatchObject({ enrolled: true, verified: false });
    expect(pending.memberships).toEqual([]);
    const blocked = await call("/api/orgs", { jar, csrf: pending.csrfToken, body: { name: "x" } });
    expect(blocked.status).toBe(403);
    expect(await blocked.json()).toMatchObject({ code: "mfa_required" });

    const wrong = await call("/api/auth/two-factor/verify-totp", { jar, body: { code: "000000" } });
    expect(wrong.status).toBeGreaterThanOrEqual(400);
    expect((await me(jar)).mfa.verified).toBe(false);

    const ok = await call("/api/auth/two-factor/verify-totp", { jar, body: { code: totp() } });
    expect(ok.status).toBe(200);
    expect((await me(jar)).mfa.verified).toBe(true);
  });

  test("disabling 2FA needs a second factor in the last 15 minutes", async () => {
    const { jar } = await signIn();
    await enableTotp(jar);
    const { user } = await me(jar);
    await sql(
      "UPDATE sessions SET mfa_verified_at = ? WHERE user_id = ?",
      Date.now() - 16 * 60_000,
      user.id,
    );
    const res = await call("/api/auth/two-factor/disable", { jar, body: {} });
    expect(res.status).toBe(403);
    expect(await res.json()).toMatchObject({ code: "reauth_required" });
    expect((await me(jar)).user.twoFactorEnabled).toBe(true);
  });
});

describe("guessing the second factor", () => {
  test("is counted per person, whatever address it comes from", async () => {
    const email = uniqueEmail();
    const { jar } = await signIn(email);
    const code = await enableTotp(jar);
    const stolen = await signIn(email);
    const statuses: number[] = [];
    // Every call() comes from a new address.
    for (let i = 0; i < 14; i++) {
      const res = await call("/api/auth/two-factor/verify-totp", {
        jar: stolen.jar,
        body: { code: String(100_000 + i) },
      });
      statuses.push(res.status);
    }
    expect(statuses.slice(-4)).toEqual([429, 429, 429, 429]);
    // Even the right code has to wait now.
    const right = await call("/api/auth/two-factor/verify-totp", {
      jar: stolen.jar,
      body: { code: code() },
    });
    expect(right.status).toBe(429);
    expect(Number(right.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  test("the count survives the limiter being evicted, and is cleared after the window", async () => {
    const stub = env.RATE_LIMITER.get(env.RATE_LIMITER.idFromName("durable-test"));
    for (let i = 0; i < 3; i++) expect((await stub.hit(3, 60_000, true)).ok).toBe(true);
    await runInDurableObject(stub, async (_i, state) => {
      expect(await state.storage.get("hits")).toHaveLength(3);
      // A fresh instance over the same storage, as after an eviction.
      const revived = new RateLimiter(state, env);
      expect((await revived.hit(3, 60_000, true)).ok).toBe(false);
    });
    await runDurableObjectAlarm(stub);
    expect((await stub.hit(3, 60_000, true)).ok).toBe(true);
  });
});

test("addresses in one IPv6 network share a limit", async () => {
  const statuses = new Set<number>();
  for (let i = 1; i <= 12; i++) {
    const res = await call("/api/auth/sign-in/magic-link", {
      body: { email: uniqueEmail(), callbackURL: "/" },
      headers: { "x-captcha-response": "pass", "cf-connecting-ip": `2001:db8:ffff:1::${i}` },
    });
    statuses.add(res.status);
  }
  expect([...statuses]).toEqual([200, 429]);
});

test("a request body bigger than anything we accept is refused unread", async () => {
  const res = await call("/api/tools/user-agent", { body: { userAgent: "a".repeat(100_000) } });
  expect(res.status).toBe(413);
});

describe("MFA-pending sessions", () => {
  test("cannot read the TOTP secret to pass step-up", async () => {
    const first = await signIn();
    await enableTotp(first.jar);
    const { jar } = await signIn(first.email);
    const res = await call("/api/auth/two-factor/get-totp-uri", { jar, body: {} });
    expect(res.status).toBe(404);
    expect(await res.text()).not.toContain("otpauth://");
    expect((await me(jar)).mfa.verified).toBe(false);
  });
});
