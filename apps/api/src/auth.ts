import { betterAuth } from "better-auth";
import { captcha } from "better-auth/plugins";
import { magicLink } from "better-auth/plugins/magic-link";
import { twoFactor } from "better-auth/plugins/two-factor";
import { passkey } from "@better-auth/passkey";
import { createAuthAdapter } from "@soc/db";
import { newId, PRODUCT_SLUG } from "@soc/shared";
import type { Config, Env } from "./env.ts";
import { sendMail } from "./lib/mail.ts";

const DAY_S = 86_400;
export const SESSION_IDLE_S = 7 * DAY_S;
export const SESSION_ABSOLUTE_MS = 30 * DAY_S * 1000;
const MAGIC_LINK_TTL_S = 10 * 60;

/** Paths whose successful completion proves a second factor on the current session. */
export const MFA_PROOF_PATHS = new Set([
  "/api/auth/two-factor/verify-totp",
  "/api/auth/two-factor/verify-backup-code",
  "/api/auth/passkey/verify-registration",
]);

/** Paths that weaken account security; they need a recent second factor. */
export const REAUTH_PATHS = new Set([
  "/api/auth/two-factor/disable",
  "/api/auth/two-factor/generate-backup-codes",
  "/api/auth/passkey/delete-passkey",
]);

function buildAuth(env: Env, config: Config) {
  const social: Parameters<typeof betterAuth>[0]["socialProviders"] = {};
  if (config.GOOGLE_CLIENT_ID && config.GOOGLE_CLIENT_SECRET) {
    social.google = {
      clientId: config.GOOGLE_CLIENT_ID,
      clientSecret: config.GOOGLE_CLIENT_SECRET,
    };
  }
  if (config.GITHUB_CLIENT_ID && config.GITHUB_CLIENT_SECRET) {
    social.github = {
      clientId: config.GITHUB_CLIENT_ID,
      clientSecret: config.GITHUB_CLIENT_SECRET,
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
    session: {
      expiresIn: SESSION_IDLE_S,
      updateAge: DAY_S,
      additionalFields: {
        mfaVerifiedAt: { type: "date", required: false, input: false },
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
          // Passkey sign-in is itself phishing-resistant MFA (SPEC §12).
          before: async (session, ctx) => ({
            data: {
              ...session,
              mfaVerifiedAt: ctx?.path === "/passkey/verify-authentication" ? new Date() : null,
            },
          }),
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
      twoFactor({ issuer: PRODUCT_SLUG, allowPasswordless: true }),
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
