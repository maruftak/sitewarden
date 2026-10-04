export interface Env {
  ENVIRONMENT: string;
  DEV_TRAFFIC_MIRROR?: string;
  DOH_URL?: string;
  DB: D1Database;
  /** Analytics Engine dataset "traffic" (SPEC §7). */
  TRAFFIC: AnalyticsEngineDataset;
  /** Daily visitor-hash salts, each expiring after 48 hours (SPEC §6). */
  SALTS: KVNamespace;
  /** Workers Rate Limiting bindings. Optional: see ADR 0008. */
  LIMIT_IP?: RateLimit;
  LIMIT_KEY?: RateLimit;
}

/** The part of the execution context our helpers use (Hono and Workers types differ). */
export interface WaitUntil {
  waitUntil(promise: Promise<unknown>): void;
}
