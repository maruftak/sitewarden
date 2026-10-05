import { z } from "zod";
import type { MailConfig } from "@soc/notify";
import type { Env } from "./env.ts";

const schema = z
  .object({
    ENVIRONMENT: z.enum(["development", "test", "staging", "production"]),
    /** Local only: also write traffic to the D1 dev mirror (ADR 0009). */
    DEV_TRAFFIC_MIRROR: z.enum(["0", "1"]).optional(),
    /** Local only: DNS-over-HTTPS resolver for crawler verification. */
    DOH_URL: z.url().optional(),
    /** Dashboard origin, for links in alerts. */
    APP_ORIGIN: z.url({ protocol: /^https?$/ }).transform((v) => new URL(v).origin),
    /** Same secret as the API's: opens sealed channel configs. */
    ENCRYPTION_KEY: z.string().min(32, "ENCRYPTION_KEY must be at least 32 characters"),
    EMAIL_TRANSPORT: z.enum(["resend", "sink"]),
    EMAIL_FROM: z.string().min(3),
    RESEND_API_KEY: z.string().min(1).optional(),
    MAIL_SINK_URL: z.url().optional(),
    TELEGRAM_BOT_TOKEN: z.string().min(1).optional(),
    /** Local only: Telegram API base for E2E. */
    TELEGRAM_API_URL: z.url().optional(),
  })
  .superRefine((c, ctx) => {
    if (c.ENVIRONMENT !== "staging" && c.ENVIRONMENT !== "production") return;
    if (c.DEV_TRAFFIC_MIRROR === "1")
      ctx.addIssue({ code: "custom", message: "DEV_TRAFFIC_MIRROR is not allowed when deployed" });
    if (c.DOH_URL)
      ctx.addIssue({ code: "custom", message: "DOH_URL is not allowed when deployed" });
    if (c.TELEGRAM_API_URL)
      ctx.addIssue({ code: "custom", message: "TELEGRAM_API_URL is not allowed when deployed" });
  });

export interface IngestConfig {
  environment: z.infer<typeof schema>["ENVIRONMENT"];
  mirror: boolean;
  dohUrl: string | undefined;
  appOrigin: string;
  encryptionKey: string;
  mail: MailConfig;
  telegramToken: string | undefined;
  telegramApi: string | undefined;
}

const cache = new WeakMap<object, IngestConfig>();

/** Validated once per isolate; throws (fail closed) on a bad or unsafe config. */
export function ingestConfig(env: Env): IngestConfig {
  const hit = cache.get(env);
  if (hit) return hit;
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    throw new Error(
      `Invalid configuration: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }
  const d = parsed.data;
  const config: IngestConfig = {
    environment: d.ENVIRONMENT,
    mirror: d.DEV_TRAFFIC_MIRROR === "1",
    dohUrl: d.DOH_URL,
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
  };
  cache.set(env, config);
  return config;
}
