import { z } from "zod";
import type { RateLimiter } from "./rate-limiter.ts";

export interface Env {
  DB: D1Database;
  /** Platform intel shared with ingest and jobs: scan requests, budget flags. */
  INTEL: KVNamespace;
  RATE_LIMITER: DurableObjectNamespace<RateLimiter>;
  ENVIRONMENT: string;
  APP_ORIGIN: string;
  BETTER_AUTH_SECRET: string;
  TURNSTILE_SECRET_KEY: string;
  TURNSTILE_VERIFY_URL?: string;
  EMAIL_TRANSPORT: string;
  EMAIL_FROM: string;
  RESEND_API_KEY?: string;
  MAIL_SINK_URL?: string;
  DOH_URL?: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  /** Analytics Engine SQL API (read-only token). */
  CF_ACCOUNT_ID?: string;
  CF_API_TOKEN?: string;
  TRAFFIC_DATASET?: string;
  /** "dev" reads the local D1 mirror (ADR 0009); refused when deployed. */
  TRAFFIC_STORE?: string;
  /** Seals notification channel configs; the ingest Worker holds the same secret. */
  ENCRYPTION_KEY: string;
  TELEGRAM_BOT_TOKEN?: string;
  /** Local/test Telegram API base; refused when deployed. */
  TELEGRAM_API_URL?: string;
  /** Analytics Engine dataset for uptime checks. */
  UPTIME_DATASET?: string;
  /** Comma-separated emails that may see the platform usage page (SPEC §16). */
  OPERATOR_EMAILS?: string;
  /** The marketing site's origin: the only one allowed to call the free tools. */
  SITE_ORIGIN?: string;
}

const optional = z.string().min(1).optional();

const configSchema = z
  .object({
    ENVIRONMENT: z.enum(["development", "test", "staging", "production"]),
    APP_ORIGIN: z.url({ protocol: /^https?$/ }).transform((v) => new URL(v).origin),
    BETTER_AUTH_SECRET: z.string().min(32, "BETTER_AUTH_SECRET must be at least 32 characters"),
    TURNSTILE_SECRET_KEY: z.string().min(1),
    TURNSTILE_VERIFY_URL: z.url().optional(),
    EMAIL_TRANSPORT: z.enum(["resend", "sink"]),
    EMAIL_FROM: z.string().min(3),
    RESEND_API_KEY: optional,
    MAIL_SINK_URL: z.url().optional(),
    DOH_URL: z.url().optional(),
    GOOGLE_CLIENT_ID: optional,
    GOOGLE_CLIENT_SECRET: optional,
    GITHUB_CLIENT_ID: optional,
    GITHUB_CLIENT_SECRET: optional,
    CF_ACCOUNT_ID: optional,
    CF_API_TOKEN: optional,
    TRAFFIC_DATASET: z
      .string()
      .regex(/^[a-z][a-z0-9_]{0,62}$/)
      .default("soc_traffic"),
    TRAFFIC_STORE: z.enum(["ae", "dev"]).optional(),
    ENCRYPTION_KEY: z.string().min(32, "ENCRYPTION_KEY must be at least 32 characters"),
    TELEGRAM_BOT_TOKEN: optional,
    TELEGRAM_API_URL: z.url().optional(),
    UPTIME_DATASET: z
      .string()
      .regex(/^[a-z][a-z0-9_]{0,62}$/)
      .default("soc_uptime"),
    SITE_ORIGIN: z
      .url({ protocol: /^https?$/ })
      .transform((v) => new URL(v).origin)
      .optional(),
    OPERATOR_EMAILS: z
      .string()
      .optional()
      .transform((v) =>
        (v ?? "")
          .split(",")
          .map((e) => e.trim().toLowerCase())
          .filter(Boolean),
      ),
  })
  .superRefine((c, ctx) => {
    const deployed = c.ENVIRONMENT === "staging" || c.ENVIRONMENT === "production";
    const fail = (message: string) => ctx.addIssue({ code: "custom", message });
    if (c.EMAIL_TRANSPORT === "resend" && !c.RESEND_API_KEY)
      fail("RESEND_API_KEY is required for resend");
    if (c.EMAIL_TRANSPORT === "sink" && !c.MAIL_SINK_URL)
      fail("MAIL_SINK_URL is required for sink");
    if (deployed) {
      // Test seams must never be live outside local runs.
      if (c.EMAIL_TRANSPORT !== "resend") fail("Deployed environments must send email via resend");
      if (c.TURNSTILE_VERIFY_URL)
        fail("TURNSTILE_VERIFY_URL override is not allowed when deployed");
      if (c.DOH_URL) fail("DOH_URL override is not allowed when deployed");
      if (c.TELEGRAM_API_URL) fail("TELEGRAM_API_URL override is not allowed when deployed");
      if (!c.APP_ORIGIN.startsWith("https://")) fail("APP_ORIGIN must be https when deployed");
      if (c.TRAFFIC_STORE === "dev") fail("TRAFFIC_STORE=dev is not allowed when deployed");
    }
  });

export type Config = z.infer<typeof configSchema>;

/** Local runs read the D1 mirror unless told otherwise; deployed runs read Analytics Engine. */
export function trafficStoreKind(c: Config): "ae" | "dev" {
  if (c.TRAFFIC_STORE) return c.TRAFFIC_STORE;
  return c.ENVIRONMENT === "development" || c.ENVIRONMENT === "test" ? "dev" : "ae";
}

const cache = new WeakMap<object, Config>();

/** Validates bindings once per isolate. Throws (fail closed) on bad config. */
export function getConfig(env: Env): Config {
  const hit = cache.get(env);
  if (hit) return hit;
  const parsed = configSchema.safeParse(env);
  if (!parsed.success) {
    throw new Error(
      `Invalid configuration: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }
  cache.set(env, parsed.data);
  return parsed.data;
}
