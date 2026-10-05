/**
 * Daily digests (SPEC §11): medium incidents queued by the site monitor go
 * out as one message per channel, about a day after the first was queued.
 * A few workspaces per hourly run keeps each run inside the free query limit.
 */
import { inArray } from "drizzle-orm";
import { createDb, schema, type QueuedNotification } from "@soc/db";
import { deliver, openChannel, type DigestItem } from "@soc/notify";
import { jobsConfig, type Env } from "../env.ts";
import { deliveryDeps } from "../lib/notify.ts";

export const DIGEST_ORGS_PER_RUN = 3;
/** A channel gets its digest once its oldest waiting item is this old. */
export const DIGEST_AGE_MS = 20 * 3_600_000;
const MAX_ITEMS = 20;

function byOrg(rows: QueuedNotification[]): Map<string, QueuedNotification[]> {
  const out = new Map<string, QueuedNotification[]>();
  for (const r of rows) out.set(r.orgId, [...(out.get(r.orgId) ?? []), r]);
  return out;
}

export async function sendDigests(env: Env, now: number): Promise<{ orgs: number; sent: number }> {
  const config = jobsConfig(env);
  const db = createDb(env);
  const due = [...byOrg(await db.jobs.queuedNotifications(500))]
    .filter(([, rows]) => now - (rows[0]?.sentAt ?? now) >= DIGEST_AGE_MS)
    .slice(0, DIGEST_ORGS_PER_RUN);
  let sent = 0;
  for (const [orgId, rows] of due) {
    const scope = db.forOrg(orgId);
    const [channels, incidents, sites] = await Promise.all([
      scope.select(schema.notificationChannels, {
        where: inArray(schema.notificationChannels.id, [...new Set(rows.map((r) => r.channelId))]),
      }),
      scope.select(schema.incidents, {
        where: inArray(
          schema.incidents.id,
          [...new Set(rows.map((r) => r.incidentId))].slice(0, 90),
        ),
        limit: 90,
      }),
      scope.select(schema.sites, { limit: 1000 }),
    ]);
    const incident = new Map(incidents.map((i) => [i.id, i]));
    const domain = new Map(sites.map((s) => [s.id, s.domainDisplay]));
    for (const channel of channels) {
      const mine = rows.filter((r) => r.channelId === channel.id);
      const items: DigestItem[] = mine.flatMap((r) => {
        const i = incident.get(r.incidentId);
        if (!i) return [];
        return [
          {
            title: i.title,
            severity: i.severity,
            site: domain.get(i.siteId) ?? "",
            url: `${config.appOrigin}/o/${orgId}/sites/${i.siteId}/incidents/${i.id}`,
          },
        ];
      });
      let status: "sent" | "failed" | "suppressed" = "suppressed";
      if (items.length && channel.enabled && channel.verifiedAt) {
        try {
          await deliver(
            await openChannel(config.encryptionKey, channel),
            {
              kind: "digest",
              title: "",
              severity: "medium",
              summary: "",
              site: "",
              url: `${config.appOrigin}/o/${orgId}/settings`,
              items: items.slice(0, MAX_ITEMS),
            },
            deliveryDeps(config, now),
          );
          status = "sent";
          sent += 1;
        } catch (err) {
          status = "failed";
          console.error("digest failed", channel.type, err instanceof Error ? err.name : "unknown");
        }
      }
      await scope.update(
        schema.notifications,
        { status, sentAt: now },
        inArray(
          schema.notifications.id,
          mine.map((r) => r.id),
        ),
      );
    }
    // Rows whose channel was removed since: nothing to send them to.
    const orphaned = rows.filter((r) => !channels.some((c) => c.id === r.channelId));
    if (orphaned.length) {
      await scope.update(
        schema.notifications,
        { status: "suppressed" },
        inArray(
          schema.notifications.id,
          orphaned.map((r) => r.id),
        ),
      );
    }
  }
  return { orgs: due.length, sent };
}
