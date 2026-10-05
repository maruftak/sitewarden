import { env } from "cloudflare:test";
import { describe, expect, test, vi } from "vitest";
import app from "../src/index.ts";
import { allowedWhileMfaPending, oauthProviders } from "../src/auth.ts";
import { getConfig, type Config, type Env } from "../src/env.ts";
import { sendMail } from "../src/lib/mail.ts";

const base = {
  ENVIRONMENT: "test",
  APP_ORIGIN: "https://app.test/",
  BETTER_AUTH_SECRET: "x".repeat(32),
  TURNSTILE_SECRET_KEY: "t",
  EMAIL_TRANSPORT: "sink",
  EMAIL_FROM: "SOC <no-reply@app.test>",
  MAIL_SINK_URL: "https://mail.test/mail",
  ENCRYPTION_KEY: "k".repeat(32),
} as unknown as Env;

const deployed = {
  ...base,
  ENVIRONMENT: "production",
  EMAIL_TRANSPORT: "resend",
  RESEND_API_KEY: "re_123",
  MAIL_SINK_URL: undefined,
} as unknown as Env;

function errorOf(overrides: Partial<Record<keyof Env, unknown>>, from: Env = base): string {
  try {
    getConfig({ ...from, ...overrides } as Env);
    return "";
  } catch (err) {
    return (err as Error).message;
  }
}

describe("configuration", () => {
  test("accepts a local config and normalises the origin", () => {
    expect(getConfig({ ...base }).APP_ORIGIN).toBe("https://app.test");
  });

  test("validates once per env object", () => {
    const e = { ...base };
    expect(getConfig(e)).toBe(getConfig(e));
  });

  test("accepts a deployed config", () => {
    expect(getConfig({ ...deployed }).ENVIRONMENT).toBe("production");
  });

  test.each([
    [{ BETTER_AUTH_SECRET: "short" }, "at least 32"],
    [{ ENCRYPTION_KEY: "short" }, "ENCRYPTION_KEY must be at least 32"],
    [{ ENCRYPTION_KEY: undefined }, "Invalid"],
    [{ ENVIRONMENT: "dev" }, "Invalid"],
    [{ EMAIL_TRANSPORT: "resend" }, "RESEND_API_KEY is required"],
    [{ MAIL_SINK_URL: undefined }, "MAIL_SINK_URL is required"],
  ])("rejects %o", (overrides, message) => {
    expect(errorOf(overrides)).toContain(message);
  });

  test.each([
    [{ EMAIL_TRANSPORT: "sink", MAIL_SINK_URL: "https://m.test" }, "via resend"],
    [{ TURNSTILE_VERIFY_URL: "https://t.test" }, "TURNSTILE_VERIFY_URL"],
    [{ DOH_URL: "https://d.test" }, "DOH_URL"],
    [{ TELEGRAM_API_URL: "https://t.test" }, "TELEGRAM_API_URL"],
    [{ APP_ORIGIN: "http://app.test" }, "must be https"],
  ])("refuses test seams when deployed: %o", (overrides, message) => {
    expect(errorOf(overrides, deployed)).toContain(message);
  });

  test("a broken config fails closed with a generic 500", async () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const res = await app.fetch(new Request("https://app.test/api/session"), {
      ...env,
      BETTER_AUTH_SECRET: "short",
    });
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "Something went wrong" });
    expect(JSON.stringify(spy.mock.calls)).not.toContain("short");
  });
});

describe("OAuth provider config", () => {
  const cfg = (o: Partial<Config>) => ({ ...getConfig({ ...base }), ...o }) as Config;

  test("a provider needs both id and secret", () => {
    expect(oauthProviders(cfg({}))).toEqual([]);
    expect(oauthProviders(cfg({ GOOGLE_CLIENT_ID: "a" }))).toEqual([]);
    expect(oauthProviders(cfg({ GITHUB_CLIENT_ID: "a", GITHUB_CLIENT_SECRET: "b" }))).toEqual([
      "github",
    ]);
    expect(
      oauthProviders(
        cfg({
          GOOGLE_CLIENT_ID: "a",
          GOOGLE_CLIENT_SECRET: "b",
          GITHUB_CLIENT_ID: "c",
          GITHUB_CLIENT_SECRET: "d",
        }),
      ),
    ).toEqual(["google", "github"]);
  });

  test("MFA-pending allowlist", () => {
    expect(allowedWhileMfaPending("/api/auth/two-factor/verify-totp")).toBe(true);
    expect(allowedWhileMfaPending("/api/auth/callback/google")).toBe(true);
    expect(allowedWhileMfaPending("/api/auth/magic-link/verify")).toBe(true);
    expect(allowedWhileMfaPending("/api/auth/two-factor/enable")).toBe(false);
    expect(allowedWhileMfaPending("/api/auth/passkey/verify-registration")).toBe(false);
  });
});

describe("mail transport", () => {
  const mail = { to: "a@example.com", subject: "Hi", text: "Body" };

  test("resend: bearer key, plain text only", async () => {
    let seen: Request | null = null;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      seen = new Request(input, init);
      return new Response(null, { status: 200 });
    });
    await sendMail(getConfig({ ...deployed }), mail);
    const req = seen as Request | null;
    expect(req?.url).toBe("https://api.resend.com/emails");
    expect(req?.headers.get("authorization")).toBe("Bearer re_123");
    expect(await req?.json()).toEqual({
      from: "SOC <no-reply@app.test>",
      to: ["a@example.com"],
      subject: "Hi",
      text: "Body",
    });
  });

  test("delivery failure throws", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 503 }));
    await expect(sendMail(getConfig({ ...base }), mail)).rejects.toThrow("(503)");
  });
});
