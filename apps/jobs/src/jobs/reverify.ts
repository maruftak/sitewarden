import { eq } from "drizzle-orm";
import { createDb, schema, type ReverifyCandidate } from "@soc/db";
import { VERIFY_METHODS, verifyAnyWay, verifyDomain } from "@soc/net";
import { FREE_TIER, newId } from "@soc/shared";
import { jobsConfig, type Env } from "../env.ts";
import { tellWorkspace } from "../lib/notify.ts";

const WEEK_MS = 7 * 86_400_000;
/** After a resolver outage, the site is due again this soon (not in a week). */
export const TRANSIENT_RETRY_MS = 6 * 3_600_000;
/** Failures in a row before verification is withdrawn; one blip should not stop scans. */
export const MAX_VERIFY_FAILURES = 2;
/**
 * Each site costs up to ~5 subrequests (DoH A + AAAA + fetch + redirects), and
 * as many again for the two other ways when the first no longer works. Four
 * per run stay inside the free cap even if all of them moved: 672 a week.
 */
export const REVERIFY_BATCH = Math.floor(FREE_TIER.subrequestsPerInvocation / 12);

export interface ReverifySummary {
  checked: number;
  passed: number;
  lost: number;
  /** Checks that could not run (our resolver failed); retried later, not counted. */
  deferred: number;
}

/**
 * Losing verification ends monitoring: events are refused and scans stop. A
 * redesign that drops the meta tag is enough, so people hear about it a week
 * before, and again when it happens.
 */
async function warn(env: Env, site: ReverifyCandidate, lost: boolean, reason: string, now: number) {
  const config = jobsConfig(env);
  const domain = site.domainAscii;
  await tellWorkspace(
    env,
    config,
    site.orgId,
    {
      kind: "monitoring",
      title: lost
        ? `Monitoring has stopped for ${domain}`
        : `Monitoring of ${domain} will stop in a week`,
      severity: "high",
      summary: lost
        ? `We could no longer confirm that you own ${domain} (${reason}), so we've stopped watching it. Confirm it again to carry on: it takes a minute, and nothing you had is lost.`
        : `Our weekly check couldn't confirm that you own ${domain}: ${reason}. This often happens after a redesign or a move. Put the record, tag or file back, or choose another way to confirm it.`,
      site: domain,
      url: `${config.appOrigin}/o/${site.orgId}/sites/${site.siteId}`,
    },
    now,
  );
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
    const opts = { dohUrl: env.DOH_URL };
    const { domainAscii, verifyToken, verifyMethod } = site;
    const result = await verifyDomain(domainAscii, verifyToken, verifyMethod, opts);
    // Perhaps they changed how they prove it: a connector instead of a DNS record, say.
    const others = VERIFY_METHODS.filter((m) => m !== verifyMethod);
    const other =
      result.ok || result.transient
        ? null
        : await verifyAnyWay(domainAscii, verifyToken, opts, others);
    if (result.ok || other?.ok) {
      summary.passed += 1;
      const verified = { verifyCheckedAt: now, verifyFailures: 0 };
      await scope.update(
        schema.sites,
        other?.method ? { ...verified, verifyMethod: other.method } : verified,
        where,
      );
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
      await warn(env, site, false, result.reason ?? "it didn't answer", now);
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
    await warn(env, site, true, result.reason ?? "it didn't answer", now);
  }
  return summary;
}
