import { z } from "zod";
import type { RateLimiter } from "./rate-limiter.ts";

export interface Env {
  DB: D1Database;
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
      if (!c.APP_ORIGIN.startsWith("https://")) fail("APP_ORIGIN must be https when deployed");
    }
  });

export type Config = z.infer<typeof configSchema>;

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
