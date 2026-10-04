import { z } from "zod";
import type { Env } from "./env.ts";

const schema = z
  .object({
    ENVIRONMENT: z.enum(["development", "test", "staging", "production"]),
    /** Local only: also write traffic to the D1 dev mirror (ADR 0009). */
    DEV_TRAFFIC_MIRROR: z.enum(["0", "1"]).optional(),
    /** Local only: DNS-over-HTTPS resolver for crawler verification. */
    DOH_URL: z.url().optional(),
  })
  .superRefine((c, ctx) => {
    if (c.ENVIRONMENT !== "staging" && c.ENVIRONMENT !== "production") return;
    if (c.DEV_TRAFFIC_MIRROR === "1")
      ctx.addIssue({ code: "custom", message: "DEV_TRAFFIC_MIRROR is not allowed when deployed" });
    if (c.DOH_URL)
      ctx.addIssue({ code: "custom", message: "DOH_URL is not allowed when deployed" });
  });

export interface IngestConfig {
  environment: z.infer<typeof schema>["ENVIRONMENT"];
  mirror: boolean;
  dohUrl: string | undefined;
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
  const config = {
    environment: parsed.data.ENVIRONMENT,
    mirror: parsed.data.DEV_TRAFFIC_MIRROR === "1",
    dohUrl: parsed.data.DOH_URL,
  };
  cache.set(env, config);
  return config;
}
