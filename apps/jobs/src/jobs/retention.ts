import { createDb } from "@soc/db";
import type { Env } from "../env.ts";

/**
 * Rows deleted per hourly run. Deletes cost D1 writes, so this is sized to
 * keep pace with what ingest stores, not to clear backlogs in one go.
 */
export const RETENTION_BUDGET = 8_000;
/** Rows of a deleted workspace removed per run (in at most 25 deletes). */
export const PURGE_BUDGET = 20_000;

export interface RetentionSummary {
  expired: Record<string, number>;
  purged: number;
  workspacesRemoved: number;
}

/** Retention (SPEC §4) for this hour's slice of sites, then deleted workspaces. */
export async function runRetention(env: Env, now: number): Promise<RetentionSummary> {
  const db = createDb(env);
  const expired = await db.jobs.purgeExpired(now, new Date(now).getUTCHours(), RETENTION_BUDGET);
  let purged = 0;
  let workspacesRemoved = 0;
  const [orgId] = await db.jobs.deletedOrgs(1);
  if (orgId) {
    const r = await db.jobs.purgeOrg(orgId, PURGE_BUDGET);
    purged = r.rows;
    if (r.done) workspacesRemoved = 1;
  }
  return { expired, purged, workspacesRemoved };
}
