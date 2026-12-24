/**
 * Weekly report (SPEC §11): every Monday, traffic, bots, incidents, uptime,
 * grade change and the top three fixes, by email to each workspace's owners.
 * Plain text only. Sent in small batches from Monday 07:00 to Tuesday 23:00
 * UTC so the free email allowance (about 100 a day) isn't used up at once.
 */
import { and, gte, inArray } from "drizzle-orm";
import { createDb, schema, type Database } from "@soc/db";
import { sendMail } from "@soc/notify";
import { PRODUCT_SLUG } from "@soc/shared";
import { jobsConfig, type Env, type JobsConfig } from "../env.ts";
import { grade, type Finding } from "@soc/scanner";

export const REPORTS_PER_RUN = 2;
/** Owners per workspace who get it (also bounds email use). */
const MAX_RECIPIENTS = 2;
const WEEK_MS = 7 * 86_400_000;
const RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as const;

/** Monday 07:00 to Tuesday 23:59 UTC. */
export function reportWindow(now: number): boolean {
  const d = new Date(now);
  return (d.getUTCDay() === 1 && d.getUTCHours() >= 7) || d.getUTCDay() === 2;
}

/** The Monday a report belongs to, as YYYY-MM-DD. */
export function reportWeek(now: number): string {
  const d = new Date(now);
  const back = (d.getUTCDay() + 6) % 7;
  return new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - back))
    .toISOString()
    .slice(0, 10);
}

const fmt = (n: number) => n.toLocaleString("en-GB");

function uptimePercent(
  changes: { ts: number; status: string }[],
  from: number,
  to: number,
): number | null {
  if (!changes.length) return null;
  let down = 0;
  let downSince: number | null = null;
  for (const c of [...changes].sort((a, b) => a.ts - b.ts)) {
    const t = Math.max(c.ts, from);
    if (c.status === "down" && downSince === null) downSince = t;
    if (c.status !== "down" && downSince !== null) {
      down += t - downSince;
      downSince = null;
    }
  }
  if (downSince !== null) down += to - downSince;
  return Math.max(0, Math.round((1 - down / (to - from)) * 10_000) / 100);
}

export async function buildReport(
  db: Database,
  config: JobsConfig,
  org: { orgId: string; name: string },
  now: number,
): Promise<string> {
  const scope = db.forOrg(org.orgId);
  const from = now - WEEK_MS;
  const [sites, rollups, incidents, changes, scans] = await Promise.all([
    scope.select(schema.sites, { limit: 1000 }),
    scope.groupSum(
      schema.rollupsHourly,
      { siteId: schema.rollupsHourly.siteId },
      {
        pageviews: schema.rollupsHourly.pageviews,
        visitors: schema.rollupsHourly.visitors,
        botRequests: schema.rollupsHourly.botRequests,
        attackEvents: schema.rollupsHourly.attackEvents,
      },
      { where: gte(schema.rollupsHourly.hour, from) },
    ),
    scope.select(schema.incidents, { where: gte(schema.incidents.firstSeen, from), limit: 1000 }),
    scope.select(schema.uptimeChanges, {
      where: gte(schema.uptimeChanges.ts, from - WEEK_MS),
      limit: 1000,
    }),
    scope.select(schema.scanResults, {
      where: gte(schema.scanResults.ts, from - WEEK_MS),
      limit: 1000,
    }),
  ]);
  const lines = [
    `Weekly report for ${org.name}: ${new Date(from).toISOString().slice(0, 10)} to ${new Date(now).toISOString().slice(0, 10)}`,
  ];
  const fixes: Finding[] = [];
  for (const site of sites.filter((s) => s.verifiedAt !== null)) {
    const week = rollups.find((r) => r.siteId === site.id);
    const inc = incidents.filter((i) => i.siteId === site.id);
    const serious = inc.filter((i) => i.severity === "high" || i.severity === "critical").length;
    const open = inc.filter((i) => i.status === "open" || i.status === "acknowledged").length;
    const up = uptimePercent(
      changes.filter((c) => c.siteId === site.id),
      from,
      now,
    );
    const siteScans = scans.filter((s) => s.siteId === site.id).sort((a, b) => b.ts - a.ts);
    const [latest, previous] = siteScans;
    const gradeNow = latest ? grade(latest.score) : null;
    const gradeBefore = previous ? grade(previous.score) : null;
    lines.push(
      "",
      site.domainDisplay,
      `- Visits: ${fmt(week?.visitors ?? 0)} (${fmt(week?.pageviews ?? 0)} page views)`,
      `- Bot requests: ${fmt(week?.botRequests ?? 0)}; attack attempts: ${fmt(week?.attackEvents ?? 0)}`,
      `- Incidents: ${fmt(inc.length)} new (${fmt(serious)} high or critical), ${fmt(open)} still open`,
      up === null ? "- Uptime: no checks yet" : `- Uptime: ${up}%`,
      gradeNow
        ? `- Security grade: ${gradeNow}${gradeBefore && gradeBefore !== gradeNow ? ` (was ${gradeBefore})` : ""}`
        : "- Security grade: not scanned yet",
    );
    for (const f of (latest?.findings ?? []) as Finding[]) {
      if (f?.severity && f.severity !== "info")
        fixes.push({ ...f, title: `${site.domainDisplay}: ${f.title}` });
    }
  }
  const top = fixes.sort((a, b) => RANK[a.severity] - RANK[b.severity]).slice(0, 3);
  if (top.length) {
    lines.push("", "Top fixes this week:", ...top.map((f, i) => `${i + 1}. ${f.title}. ${f.fix}`));
  }
  lines.push(
    "",
    `Dashboard: ${config.appOrigin}/o/${org.orgId}`,
    `Turn these off in Settings: ${config.appOrigin}/o/${org.orgId}/settings`,
  );
  return lines.join("\n");
}

export async function sendWeeklyReports(env: Env, now: number): Promise<number> {
  if (!reportWindow(now)) return 0;
  const config = jobsConfig(env);
  const db = createDb(env);
  const cursorKey = `report:${reportWeek(now)}`;
  const after = (await env.INTEL.get(cursorKey)) ?? "";
  const orgs = await db.jobs.reportOrgs(after, REPORTS_PER_RUN);
  if (!orgs.length) return 0;
  let sent = 0;
  for (const org of orgs) {
    const owners = await db.forOrg(org.orgId).select(schema.memberships, {
      where: and(inArray(schema.memberships.role, ["owner"])),
      limit: MAX_RECIPIENTS,
    });
    const emails = await db.users.emailsFor(owners.map((o) => o.userId));
    if (!emails.size) continue;
    const text = await buildReport(db, config, org, now);
    for (const to of emails.values()) {
      try {
        await sendMail(config.mail, {
          to,
          subject: `Your weekly ${PRODUCT_SLUG} report: ${org.name}`,
          text,
        });
        sent += 1;
      } catch (err) {
        console.error("weekly report failed", err instanceof Error ? err.name : "unknown");
      }
    }
  }
  await env.INTEL.put(cursorKey, orgs.at(-1)?.orgId ?? after, { expirationTtl: 8 * 86_400 });
  return sent;
}
