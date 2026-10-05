/**
 * Alert routing for one site's incidents (SPEC §11): one message per
 * incident plus one escalation, per channel policy (instant, digest, quiet
 * hours) and an hourly cap per channel. Every attempt is logged.
 */
import { and, eq, gt } from "drizzle-orm";
import { schema, type OrgScope } from "@soc/db";
import {
  alertKind,
  channelAad,
  decide,
  deliver,
  HOURLY_CAP,
  open,
  type Alert,
  type AlertSeverity,
  type ChannelConfig,
  type ChannelPolicy,
} from "@soc/notify";
import { newId } from "@soc/shared";
import type { IngestConfig } from "../config.ts";

export interface Channel extends ChannelPolicy {
  id: string;
  config: ChannelConfig;
}

export interface AlertCandidate {
  id: string;
  isNew: boolean;
  severity: AlertSeverity;
  notified?: AlertSeverity;
  escalated: boolean;
  title: string;
  riskScore: number;
  summary: string;
  actions: string[];
  possibleSuccess: boolean;
  /** It may have worked, and no alert has said so yet. */
  successNews: boolean;
}

export interface AlertOutcome {
  /** Severity now notified and whether the one escalation was used. */
  notified: AlertSeverity;
  escalated: boolean;
  /** An alert has now said it may have worked. */
  notifiedSuccess: boolean;
}

/** Enabled channels with their sealed configs opened; broken rows are skipped, never sent. */
export async function loadChannels(scope: OrgScope, key: string): Promise<Channel[]> {
  const rows = await scope.select(schema.notificationChannels, {
    where: eq(schema.notificationChannels.enabled, true),
    limit: 50,
  });
  const out: Channel[] = [];
  for (const r of rows) {
    try {
      const config = {
        type: r.type,
        ...JSON.parse(await open(key, channelAad(r.orgId, r.id), r.configEncrypted)),
      } as ChannelConfig;
      out.push({
        id: r.id,
        config,
        enabled: r.enabled,
        verifiedAt: r.verifiedAt,
        minSeverity: r.minSeverity,
        digest: r.digest,
        quietStart: r.quietStart,
        quietEnd: r.quietEnd,
        timezone: r.timezone,
      });
    } catch {
      console.error("channel config could not be opened");
    }
  }
  return out;
}

export async function sendAlerts(opts: {
  scope: OrgScope;
  config: IngestConfig;
  channels: Channel[];
  incidents: AlertCandidate[];
  site: { id: string; domain: string };
  now?: number;
}): Promise<Map<string, AlertOutcome>> {
  const now = opts.now ?? Date.now();
  const outcomes = new Map<string, AlertOutcome>();
  // The scope sets org_id on insert (SPEC §7); rows carry everything else.
  const rows: Omit<typeof schema.notifications.$inferInsert, "orgId">[] = [];
  const sentThisRun = new Map<string, number>();

  for (const inc of opts.incidents) {
    const kind = alertKind(inc.isNew, inc.severity, inc.notified, inc.escalated, inc.successNews);
    if (!kind) continue;
    outcomes.set(inc.id, {
      notified: inc.severity,
      escalated: inc.escalated || kind === "escalated",
      notifiedSuccess: inc.possibleSuccess,
    });
    for (const ch of opts.channels) {
      const decision = decide(ch, inc.severity, now);
      if (decision === "skip") continue;
      if (decision !== "send") {
        rows.push({
          id: newId(now),
          incidentId: inc.id,
          channelId: ch.id,
          sentAt: now,
          status: "queued",
        });
        continue;
      }
      const recent =
        (sentThisRun.get(ch.id) ?? 0) +
        (await opts.scope.count(
          schema.notifications,
          and(
            eq(schema.notifications.channelId, ch.id),
            eq(schema.notifications.status, "sent"),
            gt(schema.notifications.sentAt, now - 3_600_000),
          ),
        ));
      if (recent >= HOURLY_CAP) {
        rows.push({
          id: newId(now),
          incidentId: inc.id,
          channelId: ch.id,
          sentAt: now,
          status: "suppressed",
        });
        continue;
      }
      const alert: Alert = {
        kind,
        title: inc.title,
        severity: inc.severity,
        riskScore: inc.riskScore,
        summary: inc.summary,
        site: opts.site.domain,
        url: `${opts.config.appOrigin}/o/${opts.scope.orgId}/sites/${opts.site.id}/incidents/${inc.id}`,
        possibleSuccess: inc.possibleSuccess,
        actions: inc.actions,
        heldBack: recent === HOURLY_CAP - 1,
      };
      let status: "sent" | "failed" = "sent";
      try {
        await deliver(ch.config, alert, {
          mail: opts.config.mail,
          telegramToken: opts.config.telegramToken,
          telegramApi: opts.config.telegramApi,
          dohUrl: opts.config.dohUrl,
          now,
        });
        sentThisRun.set(ch.id, (sentThisRun.get(ch.id) ?? 0) + 1);
      } catch (err) {
        status = "failed";
        console.error(
          "alert delivery failed",
          ch.config.type,
          err instanceof Error ? err.name : "unknown",
        );
      }
      rows.push({ id: newId(now), incidentId: inc.id, channelId: ch.id, sentAt: now, status });
    }
  }
  await opts.scope.insert(schema.notifications, rows);
  return outcomes;
}
