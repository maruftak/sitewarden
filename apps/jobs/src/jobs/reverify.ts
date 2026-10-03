import { eq } from "drizzle-orm";
import { createDb, schema } from "@soc/db";
import { verifyDomain } from "@soc/net";
import { FREE_TIER, newId } from "@soc/shared";
import type { Env } from "../index.ts";

const WEEK_MS = 7 * 86_400_000;
/** After a resolver outage, the site is due again this soon (not in a week). */
export const TRANSIENT_RETRY_MS = 6 * 3_600_000;
/** Failures in a row before verification is withdrawn; one blip should not stop scans. */
export const MAX_VERIFY_FAILURES = 2;
/**
 * Each site costs up to ~5 subrequests (DoH A + AAAA + fetch + redirects) and
 * 2 D1 queries, so 8 per run stays inside the free per-invocation caps.
 */
export const REVERIFY_BATCH = Math.floor(FREE_TIER.subrequestsPerInvocation / 6);

export interface ReverifySummary {
  checked: number;
  passed: number;
  lost: number;
  /** Checks that could not run (our resolver failed); retried later, not counted. */
  deferred: number;
}

/** Weekly ownership re-check (SPEC §6). Active scans stop when verification is lost. */
export async function reverifySites(env: Env, now = Date.now()): Promise<ReverifySummary> {
  const db = createDb(env);
  const due = await db.jobs.sitesDueForReverify(now - WEEK_MS, REVERIFY_BATCH);
  const summary: ReverifySummary = { checked: 0, passed: 0, lost: 0, deferred: 0 };

  for (const site of due) {
    summary.checked += 1;
    const scope = db.forOrg(site.orgId);
    const where = eq(schema.sites.id, site.siteId);
    const result = await verifyDomain(site.domainAscii, site.verifyToken, site.verifyMethod, {
      dohUrl: env.DOH_URL,
    });
    if (result.ok) {
      summary.passed += 1;
      await scope.update(schema.sites, { verifyCheckedAt: now, verifyFailures: 0 }, where);
      continue;
    }
    if (result.transient) {
      // Our fault, not the customer's: don't count it, and come back soon.
      summary.deferred += 1;
      await scope.update(
        schema.sites,
        { verifyCheckedAt: now - WEEK_MS + TRANSIENT_RETRY_MS },
        where,
      );
      continue;
    }
    const failures = site.verifyFailures + 1;
    if (failures < MAX_VERIFY_FAILURES) {
      await scope.update(schema.sites, { verifyCheckedAt: now, verifyFailures: failures }, where);
      continue;
    }
    summary.lost += 1;
    await scope.update(
      schema.sites,
      { verifyCheckedAt: now, verifyFailures: failures, verifiedAt: null },
      where,
    );
    await scope.insert(schema.auditLog, {
      id: newId(),
      actorId: "system",
      action: "site.verify.lost",
      target: site.siteId,
      ip: null,
      ts: now,
    });
  }
  return summary;
}
