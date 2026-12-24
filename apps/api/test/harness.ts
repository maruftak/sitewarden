import { env } from "cloudflare:test";
import { exports } from "cloudflare:workers";
import { vi } from "vitest";
import * as OTPAuth from "otpauth";

export const ORIGIN = "https://app.test";

interface SentMail {
  to: string;
  subject: string;
  text: string;
}

/** Outbound world for the Worker under test: mail sink, Turnstile, DNS and websites. */
export const net = {
  mail: [] as SentMail[],
  dns: {} as Record<string, { A?: string[]; TXT?: string[] }>,
  http: {} as Record<string, (req: Request) => Response | Promise<Response>>,
};

export function installFakeNet(): void {
  net.mail = [];
  net.dns = {};
  net.http = {};
  const types: Record<string, number> = { A: 1, AAAA: 28, TXT: 16 };
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const req = new Request(input, init);
    const url = new URL(req.url);
    if (url.href === "https://mail.test/mail") {
      net.mail.push((await req.json()) as SentMail);
      return new Response(null, { status: 202 });
    }
    if (url.href === "https://turnstile.test/siteverify") {
      const body = (await req.json()) as Record<string, unknown>;
      return Response.json({ success: body.response === "pass", hostname: "app.test" });
    }
    if (url.hostname === "cloudflare-dns.com") {
      const name = url.searchParams.get("name") ?? "";
      const type = url.searchParams.get("type") ?? "A";
      const zone = net.dns[name];
      if (!zone) return Response.json({ Status: 3 });
      const answers = (zone as Record<string, string[] | undefined>)[type] ?? [];
      return Response.json({
        Status: 0,
        Answer: answers.map((data) => ({ name, type: types[type], data })),
      });
    }
    const handler = net.http[url.href];
    if (handler) return handler(req);
    throw new TypeError(`fake net: no route for ${url.href}`);
  });
}

/** Minimal cookie jar keyed by cookie name. */
export class Jar {
  private cookies = new Map<string, string>();
  readonly raw: string[] = [];

  absorb(res: Response): void {
    for (const c of res.headers.getSetCookie()) {
      this.raw.push(c);
      const [pair = ""] = c.split(";");
      const eq = pair.indexOf("=");
      const name = pair.slice(0, eq);
      const value = pair.slice(eq + 1);
      if (/max-age=0/i.test(c) || value === "") this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  get(name: string): string | undefined {
    return this.cookies.get(name);
  }

  set(name: string, value: string): void {
    this.cookies.set(name, value);
  }

  header(): string {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}

export interface CallOptions {
  method?: string;
  body?: unknown;
  jar?: Jar;
  csrf?: string | false;
  headers?: Record<string, string>;
}

let ipCounter = 0;

export async function call(path: string, opts: CallOptions = {}): Promise<Response> {
  const method = opts.method ?? (opts.body === undefined ? "GET" : "POST");
  ipCounter += 1;
  // A new network each time: per-address limits count IPv6 by /64.
  const ip = `2001:db8:0:${ipCounter.toString(16)}::1`;
  const headers = new Headers({ origin: ORIGIN, "cf-connecting-ip": ip, ...opts.headers });
  if (opts.body !== undefined) headers.set("content-type", "application/json");
  if (opts.jar) headers.set("cookie", opts.jar.header());
  if (opts.csrf) headers.set("x-csrf-token", opts.csrf);
  const res = await exports.default.fetch(
    new Request(`${ORIGIN}${path}`, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      redirect: "manual",
    }),
  );
  opts.jar?.absorb(res);
  return res;
}

let counter = 0;
export function uniqueEmail(tag = "user"): string {
  counter += 1;
  return `${tag}${counter}.${Date.now()}@example.com`;
}

export async function requestMagicLink(email: string, captcha = "pass"): Promise<Response> {
  return call("/api/auth/sign-in/magic-link", {
    body: { email, callbackURL: "/" },
    headers: { "x-captcha-response": captcha },
  });
}

/** Full magic-link sign-in. Returns a jar holding the session cookie. */
export async function signIn(email = uniqueEmail()): Promise<{ jar: Jar; email: string }> {
  const sent = net.mail.length;
  const res = await requestMagicLink(email);
  if (res.status !== 200)
    throw new Error(`magic link request failed: ${res.status} ${await res.text()}`);
  const mail = net.mail[sent];
  const link = mail?.text.match(/https:\/\/\S+/)?.[0];
  if (!link) throw new Error("no magic link in mail");
  const jar = new Jar();
  const verify = await call(new URL(link).pathname + new URL(link).search, { jar });
  if (verify.status >= 400) throw new Error(`magic link verify failed: ${verify.status}`);
  return { jar, email };
}

export interface Me {
  user: { id: string; email: string; twoFactorEnabled: boolean };
  mfa: {
    enrolled: boolean;
    verified: boolean;
    totp: boolean;
    passkeys: number;
    backupCodesLeft: number;
  };
  passkeyPrompt: boolean;
  csrfToken: string;
  memberships: { orgId: string; orgName: string; role: string }[];
}

export async function me(jar: Jar): Promise<Me> {
  const res = await call("/api/session", { jar });
  if (res.status !== 200) throw new Error(`session failed: ${res.status}`);
  return res.json();
}

/** Enrols TOTP on the current session and returns a code generator. */
export async function enableTotp(jar: Jar): Promise<() => string> {
  const res = await call("/api/auth/two-factor/enable", { jar, body: {} });
  if (res.status !== 200) throw new Error(`2fa enable failed: ${res.status} ${await res.text()}`);
  const { totpURI } = (await res.json()) as { totpURI: string };
  const totp = OTPAuth.URI.parse(totpURI) as OTPAuth.TOTP;
  const code = () => totp.generate();
  const verify = await call("/api/auth/two-factor/verify-totp", { jar, body: { code: code() } });
  if (verify.status !== 200)
    throw new Error(`2fa verify failed: ${verify.status} ${await verify.text()}`);
  return code;
}

/** Signed-in user with TOTP and one org they own. Ready for org routes. */
export async function owner(
  name = "Org",
): Promise<{ jar: Jar; csrf: string; orgId: string; totp: () => string }> {
  const { jar } = await signIn();
  const totp = await enableTotp(jar);
  const { csrfToken } = await me(jar);
  const res = await call("/api/orgs", { jar, csrf: csrfToken, body: { name } });
  if (res.status !== 201) throw new Error(`org create failed: ${res.status} ${await res.text()}`);
  const { org } = (await res.json()) as { org: { id: string } };
  return { jar, csrf: csrfToken, orgId: org.id, totp };
}

export async function sql(query: string, ...params: unknown[]): Promise<void> {
  await env.DB.prepare(query)
    .bind(...params)
    .run();
}

export async function sqlAll<T>(query: string, ...params: unknown[]): Promise<T[]> {
  const res = await env.DB.prepare(query)
    .bind(...params)
    .all<T>();
  return res.results;
}

/** Makes this session's second-factor proof look `minutes` old. */
export async function ageMfa(jar: Jar, minutes: number): Promise<void> {
  const { user } = await me(jar);
  await sql(
    "UPDATE sessions SET mfa_verified_at = ? WHERE user_id = ?",
    Date.now() - minutes * 60_000,
    user.id,
  );
}

export async function makeBackupCodes(jar: Jar): Promise<string[]> {
  const { csrfToken } = await me(jar);
  const res = await call("/api/account/backup-codes", { jar, csrf: csrfToken, body: {} });
  if (res.status !== 200) throw new Error(`backup codes failed: ${res.status} ${await res.text()}`);
  return ((await res.json()) as { codes: string[] }).codes;
}

/** Gives the user a passkey row directly (WebAuthn ceremonies are covered in E2E). */
export async function addPasskeyRow(userId: string): Promise<void> {
  await sql(
    "INSERT INTO passkeys (id, public_key, user_id, credential_id, counter, device_type, backed_up) VALUES (?, 'k', ?, ?, 0, 'singleDevice', 0)",
    crypto.randomUUID(),
    userId,
    crypto.randomUUID(),
  );
}

export interface ProviderProfile {
  id: string;
  email: string;
  emailVerified: boolean;
  name?: string;
}

function unsignedJwt(claims: Record<string, unknown>): string {
  const b64 = (o: unknown) =>
    btoa(JSON.stringify(o)).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  return `${b64({ alg: "RS256", kid: "test" })}.${b64(claims)}.sig`;
}

/** Fakes Google's and GitHub's token and profile endpoints for one sign-in. */
export function fakeProvider(provider: "google" | "github", profile: ProviderProfile): void {
  if (provider === "google") {
    net.http["https://oauth2.googleapis.com/token"] = () =>
      Response.json({
        access_token: "g-access",
        token_type: "Bearer",
        expires_in: 3600,
        id_token: unsignedJwt({
          iss: "https://accounts.google.com",
          aud: "google-client-id",
          sub: profile.id,
          email: profile.email,
          email_verified: profile.emailVerified,
          name: profile.name ?? "Google User",
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 3600,
        }),
      });
    return;
  }
  net.http["https://github.com/login/oauth/access_token"] = () =>
    Response.json({
      access_token: "gh-access",
      token_type: "bearer",
      scope: "read:user,user:email",
    });
  net.http["https://api.github.com/user"] = () =>
    Response.json({
      id: Number(profile.id),
      login: "octo",
      name: profile.name ?? "Octo",
      email: null,
    });
  net.http["https://api.github.com/user/emails"] = () =>
    Response.json([{ email: profile.email, primary: true, verified: profile.emailVerified }]);
}

export interface OAuthResult {
  jar: Jar;
  authorizeUrl: URL;
  callback: Response;
  location: URL;
}

/** Runs sign-in/social then the provider callback, as the browser would. */
export async function oauthSignIn(
  provider: "google" | "github",
  profile: ProviderProfile,
  jar = new Jar(),
): Promise<OAuthResult> {
  fakeProvider(provider, profile);
  const start = await call("/api/auth/sign-in/social", {
    jar,
    body: { provider, callbackURL: "/", errorCallbackURL: "/login" },
  });
  if (start.status !== 200)
    throw new Error(`social start failed: ${start.status} ${await start.text()}`);
  const { url } = (await start.json()) as { url: string };
  const authorizeUrl = new URL(url);
  const state = authorizeUrl.searchParams.get("state") ?? "";
  const callback = await call(
    `/api/auth/callback/${provider}?code=fake-code&state=${encodeURIComponent(state)}`,
    { jar },
  );
  return {
    jar,
    authorizeUrl,
    callback,
    location: new URL(callback.headers.get("location") ?? "/", ORIGIN),
  };
}
