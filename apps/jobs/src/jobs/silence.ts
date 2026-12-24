/**
 * Noticing that a site has gone quiet. A theme update, a new host or a
 * deactivated plugin can disconnect a site without anyone meaning to, and
 * someone who breaks in may switch monitoring off first. Either way "no
 * alerts" would look like good news, so say it out loud.
 */
import { createDb, type SiteRef } from "@soc/db";
import { jobsConfig, type Env } from "../env.ts";
import { tellWorkspace } from "../lib/notify.ts";
import { siteList } from "./uptime.ts";

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
/** Quiet for this long, on a site that normally hears something every day. */
export const QUIET_MS = 24 * HOUR_MS;
/** Days with traffic in the week before, below which a quiet day means nothing. */
export const BUSY_DAYS = 6;
/** Which minute of the hour the minute job runs this. */
export const SILENCE_MINUTE = 31;
/** Each site is looked at once a day. */
const SLICES = 24;
const MAX_PER_RUN = 40;

const marker = (siteId: string) => `quiet:${siteId}`;

/** This hour's share of the sites. */
export function dueSites(list: readonly SiteRef[], now: number): SiteRef[] {
  const hour = Math.floor(now / HOUR_MS) % SLICES;
  return list.filter((_, i) => i % SLICES === hour).slice(0, MAX_PER_RUN);
}

/** Returns the sites whose owners were told. */
export async function checkSilence(env: Env, now: number): Promise<string[]> {
  const db = createDb(env);
  const sites = dueSites(await siteList(env), now);
  if (!sites.length) return [];
  const activity = await db.jobs.recentActivity(sites, now - 9 * DAY_MS);
  const quiet = sites.flatMap((site) => {
    const a = activity.get(site.siteId);
    // The hour in progress isn't rolled up yet, hence the extra hour.
    return a && a.days >= BUSY_DAYS && now - a.lastHour > QUIET_MS + 2 * HOUR_MS
      ? [{ site, lastHour: a.lastHour }]
      : [];
  });
  if (!quiet.length) return [];
  const down = new Set(
    (await db.jobs.uptimeStates(quiet.map((q) => q.site)))
      .filter((s) => s.status === "down")
      .map((s) => s.siteId),
  );
  const config = jobsConfig(env);
  const told: string[] = [];
  for (const { site, lastHour } of quiet) {
    // A site that's down has had its own message. One message per silence.
    if (down.has(site.siteId)) continue;
    if ((await env.INTEL.get(marker(site.siteId))) === String(lastHour)) continue;
    await env.INTEL.put(marker(site.siteId), String(lastHour), { expirationTtl: 30 * 86_400 });
    const when = new Date(lastHour + HOUR_MS).toISOString().slice(0, 16).replace("T", " ");
    await tellWorkspace(
      env,
      config,
      site.orgId,
      {
        kind: "monitoring",
        title: `We've stopped hearing from ${site.domainAscii}`,
        severity: "high",
        summary: `Your site answers, but no visits, requests or logins have reached us since about ${when} UTC, and there's normally something every day. While that lasts, we can't see attacks. If you changed your theme, hosting or plugins, the connection was probably lost: open the Connect page to set it up again. If nobody changed anything, check who has access to your site.`,
        site: site.domainAscii,
        url: `${config.appOrigin}/o/${site.orgId}/sites/${site.siteId}/connect`,
      },
      now,
    );
    told.push(site.siteId);
  }
  return told;
}
