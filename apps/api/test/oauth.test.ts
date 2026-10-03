import { describe, expect, test } from "vitest";
import { call, enableTotp, me, net, oauthSignIn, signIn, sqlAll, uniqueEmail } from "./harness.ts";

let n = 1000;
const providerId = () => String((n += 1));

describe("OAuth sign-in start", () => {
  test("lists both providers for the dashboard", async () => {
    const res = await call("/api/session/providers");
    expect(await res.json()).toEqual({ oauth: ["google", "github"] });
  });

  test.each(["google", "github"] as const)(
    "%s authorize URL carries our callback, state and PKCE",
    async (provider) => {
      const { authorizeUrl } = await oauthSignIn(provider, {
        id: providerId(),
        email: uniqueEmail(),
        emailVerified: true,
      });
      expect(authorizeUrl.origin).toBe(
        provider === "google" ? "https://accounts.google.com" : "https://github.com",
      );
      const q = authorizeUrl.searchParams;
      expect(q.get("redirect_uri")).toBe(`https://app.test/api/auth/callback/${provider}`);
      expect(q.get("client_id")).toBe(`${provider}-client-id`);
      expect(q.get("state")).toBeTruthy();
      expect(q.get("code_challenge_method")).toBe("S256");
    },
  );

  test("token exchange sends the same redirect_uri and the PKCE verifier", async () => {
    let sent: URLSearchParams | null = null;
    const email = uniqueEmail();
    const run = oauthSignIn("google", { id: providerId(), email, emailVerified: true });
    const fake = net.http["https://oauth2.googleapis.com/token"];
    net.http["https://oauth2.googleapis.com/token"] = async (req) => {
      sent = new URLSearchParams(await req.clone().text());
      return fake ? fake(req) : Response.error();
    };
    await run;
    const params = sent as URLSearchParams | null;
    expect(params?.get("redirect_uri")).toBe("https://app.test/api/auth/callback/google");
    expect(params?.get("code")).toBe("fake-code");
    expect(params?.get("code_verifier")?.length).toBeGreaterThanOrEqual(43);
  });
});

describe("OAuth new accounts", () => {
  test.each(["google", "github"] as const)(
    "%s with a verified email creates a signed-in account",
    async (provider) => {
      const email = uniqueEmail(provider);
      const { jar, callback, location } = await oauthSignIn(provider, {
        id: providerId(),
        email,
        emailVerified: true,
      });
      expect(callback.status).toBe(302);
      expect(location.pathname).toBe("/");
      expect(jar.get("__Host-sa.session_token")).toBeTruthy();
      const session = await me(jar);
      expect(session.user.email).toBe(email);
      expect(session.mfa).toMatchObject({ enrolled: false, verified: true });
      expect(session.passkeyPrompt).toBe(true);
    },
  );

  test.each(["google", "github"] as const)(
    "%s with an unverified email creates nothing",
    async (provider) => {
      const email = uniqueEmail(provider);
      const { jar, location } = await oauthSignIn(provider, {
        id: providerId(),
        email,
        emailVerified: false,
      });
      expect(location.pathname).toBe("/login");
      expect(location.searchParams.get("error")).toBe("email_not_verified");
      expect(jar.get("__Host-sa.session_token")).toBeUndefined();
      expect(await sqlAll("SELECT id FROM users WHERE email = ?", email)).toEqual([]);
    },
  );

  test("a forged callback without our state cookie is refused", async () => {
    const res = await call("/api/auth/callback/google?code=x&state=forged");
    const location = new URL(res.headers.get("location") ?? "/", "https://app.test");
    expect(location.pathname).toBe("/login");
    expect(location.searchParams.get("error")).toBeTruthy();
  });
});

describe("OAuth account linking", () => {
  test.each(["google", "github"] as const)(
    "%s links to an existing account when the email is verified",
    async (provider) => {
      const existing = await signIn();
      const before = await me(existing.jar);
      const { jar } = await oauthSignIn(provider, {
        id: providerId(),
        email: existing.email,
        emailVerified: true,
      });
      expect((await me(jar)).user.id).toBe(before.user.id);
      const accounts = await sqlAll<{ provider_id: string }>(
        "SELECT provider_id FROM accounts WHERE user_id = ?",
        before.user.id,
      );
      expect(accounts.map((a) => a.provider_id)).toContain(provider);
    },
  );

  test.each(["google", "github"] as const)(
    "%s never links when the provider has not verified the email",
    async (provider) => {
      const existing = await signIn();
      const before = await me(existing.jar);
      const { jar, location } = await oauthSignIn(provider, {
        id: providerId(),
        email: existing.email,
        emailVerified: false,
      });
      expect(["account_not_linked", "email_not_verified"]).toContain(
        location.searchParams.get("error"),
      );
      expect(jar.get("__Host-sa.session_token")).toBeUndefined();
      const accounts = await sqlAll<{ provider_id: string }>(
        "SELECT provider_id FROM accounts WHERE user_id = ?",
        before.user.id,
      );
      expect(accounts.map((a) => a.provider_id)).not.toContain(provider);
    },
  );

  test("email match is case-insensitive", async () => {
    const existing = await signIn();
    const before = await me(existing.jar);
    const { jar } = await oauthSignIn("google", {
      id: providerId(),
      email: existing.email.toUpperCase(),
      emailVerified: true,
    });
    expect((await me(jar)).user.id).toBe(before.user.id);
  });
});

describe("OAuth sessions and step-up MFA", () => {
  test.each(["google", "github"] as const)(
    "%s sign-in for a user with TOTP must step up before any org route",
    async (provider) => {
      const first = await signIn();
      const totp = await enableTotp(first.jar);
      const { jar } = await oauthSignIn(provider, {
        id: providerId(),
        email: first.email,
        emailVerified: true,
      });
      const pending = await me(jar);
      expect(pending.mfa).toMatchObject({ enrolled: true, verified: false });
      expect(pending.memberships).toEqual([]);
      expect(pending.passkeyPrompt).toBe(false);

      const blocked = await call("/api/orgs", {
        jar,
        csrf: pending.csrfToken,
        body: { name: "x" },
      });
      expect(blocked.status).toBe(403);
      expect(await blocked.json()).toMatchObject({ code: "mfa_required" });

      const enrol = await call("/api/auth/two-factor/enable", { jar, body: {} });
      expect(enrol.status).toBe(403);

      const ok = await call("/api/auth/two-factor/verify-totp", { jar, body: { code: totp() } });
      expect(ok.status).toBe(200);
      expect((await me(jar)).mfa.verified).toBe(true);
    },
  );

  test("OAuth session cookie is __Host- and has no Domain", async () => {
    const { jar } = await oauthSignIn("github", {
      id: providerId(),
      email: uniqueEmail(),
      emailVerified: true,
    });
    const cookie = jar.raw.find((c) => c.startsWith("__Host-sa.session_token="));
    expect(cookie).toMatch(/HttpOnly/i);
    expect(cookie).not.toMatch(/Domain=/i);
  });
});
