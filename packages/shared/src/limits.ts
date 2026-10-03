/**
 * Cloudflare free-tier limits (SPEC §4). Verified against official docs on
 * 2026-10-03; re-check before relying on a number (SPEC §17 rule 8).
 * All daily limits reset at 00:00 UTC; free plan fails instead of billing.
 */
export const FREE_TIER = {
  workersRequestsPerDay: 100_000,
  workersCpuMsPerRequest: 10,
  d1RowsReadPerDay: 5_000_000,
  d1RowsWrittenPerDay: 100_000,
  d1StorageBytes: 5 * 1024 ** 3,
  analyticsEngineWritesPerDay: 100_000,
  analyticsEngineQueriesPerDay: 10_000,
  kvWritesPerDay: 1_000,
  durableObjectRequestsPerDay: 100_000,
  durableObjectRowsWrittenPerDay: 100_000,
  /** Outbound fetches per Worker invocation (free plan). */
  subrequestsPerInvocation: 50,
  /** D1 queries per Worker invocation (free plan). */
  d1QueriesPerInvocation: 50,
} as const;

/** Budget target: every projected metric must stay under this share (SPEC §16). */
export const BUDGET_TARGET_RATIO = 0.6;
/** Global guard raises sampling at this share of the D1 write limit (SPEC §4). */
export const GLOBAL_GUARD_RATIO = 0.8;

export const PER_SITE_SECURITY_EVENT_QUOTA = 2_000;
/** Durable Objects flush buffered events to D1 at most this often. */
export const DO_FLUSH_INTERVAL_MS = 60_000;

export const RETENTION_DAYS = {
  securityEvents: 14,
  incidents: 90,
  rollupsHourly: 395,
} as const;

export const INGEST_LIMITS = {
  collectMaxBytes: 2 * 1024,
  eventsMaxCount: 100,
  eventsMaxBytes: 256 * 1024,
  logsMaxLines: 500,
  logsMaxBytes: 512 * 1024,
  rawEventMaxBytes: 4 * 1024,
  queryStringMaxBytes: 1024,
  hmacMaxSkewMs: 5 * 60_000,
} as const;
