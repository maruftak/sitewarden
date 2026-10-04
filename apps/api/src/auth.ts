import { betterAuth } from "better-auth";
import { captcha } from "better-auth/plugins";
import { magicLink } from "better-auth/plugins/magic-link";
import { twoFactor } from "better-auth/plugins/two-factor";
import { passkey } from "@better-auth/passkey";
import { createAuthAdapter, createDb } from "@soc/db";
import { deviceLabel, newId, PRODUCT_SLUG } from "@soc/shared";
import type { Config, Env } from "./env.ts";
import { sendMail } from "./lib/mail.ts";

const DAY_S = 86_400;
export const SESSION_IDLE_S = 7 * DAY_S;
export const SESSION_ABSOLUTE_MS = 30 * DAY_S * 1000;
/** A browser and system not used to sign in for this long counts as new. */
const KNOWN_DEVICE_MS = 90 * DAY_S * 1000;

interface NewSession {
  id: string;
  userId: string;
  userAgent?: string | null;
  ipAddress?: string | null;
}

/**
 * Tells the user about a sign-in from a browser and system they haven't used
 * lately (SPEC §12). Their very first sign-in has nothing to compare against.
 * Never blocks or fails a sign-in.
 */
async function newDeviceNotice(env: Env, config: Config, s: NewSession): Promise<void> {
  try {
    const db = createDb(env);
    const others = await db.users.recentUserAgents(s.userId, s.id, Date.now() - KNOWN_DEVICE_MS);
    const label = deviceLabel(s.userAgent);
    if (others.length === 0 || others.some((ua) => deviceLabel(ua) === label)) return;
    const email = (await db.users.emailsFor([s.userId])).get(s.userId);
    if (!email) return;
    const when = new Date().toISOString().slice(0, 16).replace("T", " ");
    await sendMail(config, {
      to: email,
      subject: `New sign-in from ${label}`,
      text: [
        `Your ${PRODUCT_SLUG} account was signed in from ${label} at ${when} UTC${s.ipAddress ? ` (IP address ${s.ipAddress})` : ""}.`,
        "",
        "If this was you, there's nothing to do.",
        "",
        `If it wasn't, sign in at ${config.APP_ORIGIN} and open Account security: sign out of other sessions and add a passkey.`,
      ].join("\n"),
    });
  } catch {
    console.error("new device notice failed");
  }
}
const MAGIC_LINK_TTL_S = 10 * 60;
const PASSKEY_SIGN_IN = "/passkey/verify-authentication";

const AUTH = "/api/auth";

/** Paths whose successful completion proves a second factor on the current session. */
export const MFA_PROOF_PATHS: ReadonlySet<string> = new Set([
  `${AUTH}/two-factor/verify-totp`,
  `${AUTH}/passkey/verify-registration`,
]);

/** Paths that weaken account security; they need a recent second factor. */
export const REAUTH_PATHS: ReadonlySet<string> = new Set([
  `${AUTH}/two-factor/disable`,
  `${AUTH}/passkey/delete-passkey`,
]);

/** Paths that may rotate the session token; MFA state is carried to the new session. */
export const ROTATING_PATHS: ReadonlySet<string> = new Set([
  `${AUTH}/two-factor/enable`,
  `${AUTH}/two-factor/disable`,
  `${AUTH}/two-factor/verify-totp`,
  `${AUTH}/passkey/verify-registration`,
]);

/**
 * Better Auth endpoints we never serve. get-totp-uri hands the TOTP secret to
 * any session (with allowPasswordless), so it would let an MFA-pending session
 * pass step-up. Backup codes are our own (routes/account.ts, ADR 0007).
 */
export const BLOCKED_PATHS: ReadonlySet<string> = new Set([
  `${AUTH}/two-factor/get-totp-uri`,
  `${AUTH}/two-factor/verify-backup-code`,
  `${AUTH}/two-factor/generate-backup-codes`,
  `${AUTH}/two-factor/view-backup-codes`,
  `${AUTH}/two-factor/send-otp`,
  `${AUTH}/two-factor/verify-otp`,
]);

/** Everything an MFA-pending session may call: finish step-up, read state, or leave. */
const PENDING_PATHS: ReadonlySet<string> = new Set([
  `${AUTH}/get-session`,
  `${AUTH}/sign-out`,
  `${AUTH}/two-factor/verify-totp`,
  `${AUTH}/passkey/generate-authenticate-options`,
  `${AUTH}/passkey/verify-authentication`,
]);
const PENDING_PREFIXES = [`${AUTH}/sign-in/`, `${AUTH}/magic-link/`, `${AUTH}/callback/`];

export function allowedWhileMfaPending(path: string): boolean {
  return PENDING_PATHS.has(path) || PENDING_PREFIXES.some((p) => path.startsWith(p));
}

/** Providers the dashboard may offer, in display order. */
export function oauthProviders(config: Config): ("google" | "github")[] {
  const out: ("google" | "github")[] = [];
  if (config.GOOGLE_CLIENT_ID && config.GOOGLE_CLIENT_SECRET) out.push("google");
  if (config.GITHUB_CLIENT_ID && config.GITHUB_CLIENT_SECRET) out.push("github");
  return out;
}

function buildAuth(env: Env, config: Config) {
  const social: Parameters<typeof betterAuth>[0]["socialProviders"] = {};
  const providers = oauthProviders(config);
  if (providers.includes("google")) {
    social.google = {
      clientId: config.GOOGLE_CLIENT_ID ?? "",
      clientSecret: config.GOOGLE_CLIENT_SECRET ?? "",
    };
  }
  if (providers.includes("github")) {
    social.github = {
      clientId: config.GITHUB_CLIENT_ID ?? "",
      clientSecret: config.GITHUB_CLIENT_SECRET ?? "",
    };
  }
  const appUrl = new URL(config.APP_ORIGIN);

  return betterAuth({
    appName: PRODUCT_SLUG,
    baseURL: config.APP_ORIGIN,
    basePath: "/api/auth",
    secret: config.BETTER_AUTH_SECRET,
    database: createAuthAdapter(env),
    trustedOrigins: [config.APP_ORIGIN],
    telemetry: { enabled: false },
    emailAndPassword: { enabled: false },
    socialProviders: social,
    // OAuth failures land on the sign-in page with ?error=<code>, not Better Auth's error page.
    onAPIError: { errorURL: `${config.APP_ORIGIN}/login` },
    account: {
      // Implicit linking by email only when the provider says the email is
      // verified: no provider is trusted by name (ADR 0007).
      accountLinking: {
        enabled: true,
        trustedProviders: [],
        requireLocalEmailVerified: true,
        allowDifferentEmails: false,
      },
    },
    user: {
      // An unverified provider email must never create, link or sign in to an
      // account: that is how accounts get pre-hijacked.
      validateUserInfo: ({ user, source }) =>
        source.method === "oauth" && user.emailVerified !== true
          ? {
              error: "email_not_verified",
              errorDescription: "Your provider has not verified this email address",
            }
          : undefined,
    },
    session: {
      expiresIn: SESSION_IDLE_S,
      updateAge: DAY_S,
      additionalFields: {
        mfaVerifiedAt: { type: "date", required: false, input: false },
        passkeyPromptAt: { type: "date", required: false, input: false },
      },
    },
    advanced: {
      cookiePrefix: "sa",
      useSecureCookies: appUrl.protocol === "https:",
      database: { generateId: () => newId() },
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] },
    },
    // Our Durable Object limiter (index.ts) covers auth paths; Better Auth's
    // in-memory limiter is per-isolate and would give false confidence.
    rateLimit: { enabled: false },
    databaseHooks: {
      session: {
        create: {
          // Passkey sign-in is itself phishing-resistant MFA (SPEC §12), and
          // needs no "add a passkey" prompt. Every other new session starts unproven.
          before: async (session, ctx) => {
            const byPasskey = ctx?.path === PASSKEY_SIGN_IN;
            return {
              data: {
                ...session,
                mfaVerifiedAt: byPasskey ? new Date() : null,
                passkeyPromptAt: byPasskey ? new Date() : null,
              },
            };
          },
          after: async (session) => newDeviceNotice(env, config, session),
        },
      },
    },
    plugins: [
      magicLink({
        expiresIn: MAGIC_LINK_TTL_S,
        storeToken: "hashed",
        async sendMagicLink({ email, url }) {
          await sendMail(config, {
            to: email,
            subject: "Your sign-in link",
            text: [
              "Use this link to sign in. It works once and expires in 10 minutes.",
              "",
              url,
              "",
              "If you did not ask for this, you can ignore this email.",
            ].join("\n"),
          });
        },
      }),
      twoFactor({
        issuer: PRODUCT_SLUG,
        allowPasswordless: true,
        // Better Auth's own codes are switched off: ours are hashed (ADR 0007).
        backupCodeOptions: { customBackupCodesGenerate: () => [] },
      }),
      passkey({ rpID: appUrl.hostname, rpName: PRODUCT_SLUG, origin: config.APP_ORIGIN }),
      captcha({
        provider: "cloudflare-turnstile",
        secretKey: config.TURNSTILE_SECRET_KEY,
        endpoints: ["/sign-in/magic-link"],
        // Turnstile's test keys report a fixed hostname, so only pin it when deployed.
        ...(config.ENVIRONMENT === "staging" || config.ENVIRONMENT === "production"
          ? { allowedHostnames: [appUrl.hostname] }
          : {}),
        ...(config.TURNSTILE_VERIFY_URL
          ? { siteVerifyURLOverride: config.TURNSTILE_VERIFY_URL }
          : {}),
      }),
    ],
  });
}

export type Auth = ReturnType<typeof buildAuth>;
export type AuthSession = NonNullable<Awaited<ReturnType<Auth["api"]["getSession"]>>>;

const cache = new WeakMap<object, Auth>();

/** One Better Auth instance per isolate (construction is CPU-heavy for the 10 ms budget). */
export function getAuth(env: Env, config: Config): Auth {
  const hit = cache.get(env);
  if (hit) return hit;
  const auth = buildAuth(env, config);
  cache.set(env, auth);
  return auth;
}
