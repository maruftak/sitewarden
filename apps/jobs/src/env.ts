import { z } from "zod";
import type { MailConfig } from "@soc/notify";

export interface Env {
  DB: D1Database;
  /** Platform intel (Tor exits, budget flags) and the jobs' own small state. */
  INTEL: KVNamespace;
  /** Analytics Engine "uptime" dataset: one point per check (SPEC §7). */
  UPTIME?: AnalyticsEngineDataset;
  ENVIRONMENT: string;
  APP_ORIGIN: string;
  /** Opens sealed notification channels; same secret as the API and ingest. */
  ENCRYPTION_KEY: string;
  EMAIL_TRANSPORT: string;
  EMAIL_FROM: string;
  RESEND_API_KEY?: string;
  MAIL_SINK_URL?: string;
  TELEGRAM_BOT_TOKEN?: string;
  /** Local/test Telegram API base; refused when deployed. */
  TELEGRAM_API_URL?: string;
  /** Local/test only; production uses Cloudflare's resolver. */
  DOH_URL?: string;
  /** The platform operator: budget and usage warnings (SPEC §4, §16). */
  OWNER_EMAIL?: string;
  /** Analytics Engine SQL and GraphQL APIs (read-only token). */
  CF_ACCOUNT_ID?: string;
  CF_API_TOKEN?: string;
  TRAFFIC_DATASET?: string;
  /** "dev" reads the local D1 traffic mirror; refused when deployed. */
  TRAFFIC_STORE?: string;
}

const optional = z.string().min(1).optional();

const schema = z
  .object({
    ENVIRONMENT: z.enum(["development", "test", "staging", "production"]),
    APP_ORIGIN: z.url({ protocol: /^https?$/ }).transform((v) => new URL(v).origin),
    ENCRYPTION_KEY: z.string().min(32, "ENCRYPTION_KEY must be at least 32 characters"),
    EMAIL_TRANSPORT: z.enum(["resend", "sink"]),
    EMAIL_FROM: z.string().min(3),
    RESEND_API_KEY: optional,
    MAIL_SINK_URL: z.url().optional(),
    TELEGRAM_BOT_TOKEN: optional,
    TELEGRAM_API_URL: z.url().optional(),
    DOH_URL: z.url().optional(),
    OWNER_EMAIL: z.email().optional(),
    CF_ACCOUNT_ID: optional,
    CF_API_TOKEN: optional,
    TRAFFIC_DATASET: z
      .string()
      .regex(/^[a-z][a-z0-9_]{0,62}$/)
      .default("soc_traffic"),
    TRAFFIC_STORE: z.enum(["ae", "dev"]).optional(),
  })
  .superRefine((c, ctx) => {
    const fail = (message: string) => ctx.addIssue({ code: "custom", message });
    if (c.EMAIL_TRANSPORT === "resend" && !c.RESEND_API_KEY)
      fail("RESEND_API_KEY is required for resend");
    if (c.EMAIL_TRANSPORT === "sink" && !c.MAIL_SINK_URL)
      fail("MAIL_SINK_URL is required for sink");
    if (c.ENVIRONMENT !== "staging" && c.ENVIRONMENT !== "production") return;
    // Test seams must never be live outside local runs.
    if (c.EMAIL_TRANSPORT !== "resend") fail("Deployed environments must send email via resend");
    if (c.DOH_URL) fail("DOH_URL override is not allowed when deployed");
    if (c.TELEGRAM_API_URL) fail("TELEGRAM_API_URL override is not allowed when deployed");
    if (c.TRAFFIC_STORE === "dev") fail("TRAFFIC_STORE=dev is not allowed when deployed");
    if (!c.APP_ORIGIN.startsWith("https://")) fail("APP_ORIGIN must be https when deployed");
  });

export type TrafficSource =
  | { kind: "dev" }
  | { kind: "ae"; accountId: string; apiToken: string; dataset: string }
  | { kind: "none" };

export interface JobsConfig {
  environment: z.infer<typeof schema>["ENVIRONMENT"];
  appOrigin: string;
  encryptionKey: string;
  mail: MailConfig;
  telegramToken: string | undefined;
  telegramApi: string | undefined;
  dohUrl: string | undefined;
  ownerEmail: string | undefined;
  /** Where hourly rollups read traffic from. */
  traffic: TrafficSource;
  /** Cloudflare account API access, for usage figures. */
  cloudflare: { accountId: string; apiToken: string } | null;
}

const cache = new WeakMap<object, JobsConfig>();

/** Validated once per isolate; throws (fail closed) on a bad or unsafe config. */
export function jobsConfig(env: Env): JobsConfig {
  const hit = cache.get(env);
  if (hit) return hit;
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    throw new Error(
      `Invalid configuration: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }
  const d = parsed.data;
  const local = d.ENVIRONMENT === "development" || d.ENVIRONMENT === "test";
  const cloudflare =
    d.CF_ACCOUNT_ID && d.CF_API_TOKEN
      ? { accountId: d.CF_ACCOUNT_ID, apiToken: d.CF_API_TOKEN }
      : null;
  const kind = d.TRAFFIC_STORE ?? (local ? "dev" : "ae");
  const config: JobsConfig = {
    environment: d.ENVIRONMENT,
    appOrigin: d.APP_ORIGIN,
    encryptionKey: d.ENCRYPTION_KEY,
    mail: {
      transport: d.EMAIL_TRANSPORT,
      from: d.EMAIL_FROM,
      resendApiKey: d.RESEND_API_KEY,
      sinkUrl: d.MAIL_SINK_URL,
    },
    telegramToken: d.TELEGRAM_BOT_TOKEN,
    telegramApi: d.TELEGRAM_API_URL,
    dohUrl: d.DOH_URL,
    ownerEmail: d.OWNER_EMAIL,
    traffic:
      kind === "dev"
        ? { kind: "dev" }
        : cloudflare
          ? { kind: "ae", ...cloudflare, dataset: d.TRAFFIC_DATASET }
          : { kind: "none" },
    cloudflare,
  };
  cache.set(env, config);
  return config;
}
