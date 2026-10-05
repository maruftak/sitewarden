import type { BudgetGuard } from "./monitor/budget-guard.ts";
import type { SiteMonitor } from "./monitor/site-monitor.ts";

export interface Env {
  ENVIRONMENT: string;
  DEV_TRAFFIC_MIRROR?: string;
  DOH_URL?: string;
  APP_ORIGIN: string;
  ENCRYPTION_KEY: string;
  EMAIL_TRANSPORT: string;
  EMAIL_FROM: string;
  RESEND_API_KEY?: string;
  MAIL_SINK_URL?: string;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_API_URL?: string;
  /** Workers AI, bound only when deployed (ADR 0011). */
  AI?: Ai;
  DB: D1Database;
  /** Analytics Engine dataset "traffic" (SPEC §7). */
  TRAFFIC: AnalyticsEngineDataset;
  /** Daily visitor-hash salts, each expiring after 48 hours (SPEC §6). */
  SALTS: KVNamespace;
  /** Platform intel shared with the jobs Worker: Tor exits, budget alerts. */
  INTEL: KVNamespace;
  SITE_MONITOR: DurableObjectNamespace<SiteMonitor>;
  BUDGET_GUARD: DurableObjectNamespace<BudgetGuard>;
  /** Workers Rate Limiting bindings. Optional: see ADR 0008. */
  LIMIT_IP?: RateLimit;
  LIMIT_KEY?: RateLimit;
}

/** The part of the execution context our helpers use (Hono and Workers types differ). */
export interface WaitUntil {
  waitUntil(promise: Promise<unknown>): void;
}
