/**
 * Routing and noise control (SPEC §11): critical and high go instantly,
 * medium to the daily digest, low stays on the dashboard. Quiet hours hold
 * everything but critical. A channel sends at most 20 messages an hour.
 */
import type { AlertSeverity } from "./message.ts";

export const HOURLY_CAP = 20;
const RANK: Record<AlertSeverity, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export const severityRank = (s: AlertSeverity) => RANK[s];

export interface ChannelPolicy {
  enabled: boolean;
  verifiedAt: number | null;
  minSeverity: AlertSeverity;
  digest: boolean;
  quietStart: number | null;
  quietEnd: number | null;
  timezone: string;
}

export type Decision = "send" | "digest" | "quiet" | "skip";

/** Minutes after local midnight in the channel's time zone. */
export function localMinutes(now: number, timeZone: string): number {
  try {
    const parts = new Intl.DateTimeFormat("en-GB", {
      timeZone,
      hour: "2-digit",
      minute: "2-digit",
      hourCycle: "h23",
    }).formatToParts(now);
    const h = Number(parts.find((p) => p.type === "hour")?.value ?? 0);
    const m = Number(parts.find((p) => p.type === "minute")?.value ?? 0);
    return h * 60 + m;
  } catch {
    const d = new Date(now);
    return d.getUTCHours() * 60 + d.getUTCMinutes();
  }
}

export function inQuietHours(
  now: number,
  p: Pick<ChannelPolicy, "quietStart" | "quietEnd" | "timezone">,
): boolean {
  if (p.quietStart === null || p.quietEnd === null || p.quietStart === p.quietEnd) return false;
  const m = localMinutes(now, p.timezone);
  // Windows may wrap midnight (22:00-07:00).
  return p.quietStart < p.quietEnd
    ? m >= p.quietStart && m < p.quietEnd
    : m >= p.quietStart || m < p.quietEnd;
}

export function decide(p: ChannelPolicy, severity: AlertSeverity, now: number): Decision {
  if (!p.enabled || !p.verifiedAt) return "skip";
  if (RANK[severity] < RANK.medium) return "skip";
  if (RANK[severity] >= RANK[p.minSeverity]) {
    return severity !== "critical" && inQuietHours(now, p) ? "quiet" : "send";
  }
  return p.digest ? "digest" : "skip";
}

/**
 * One message per incident, plus one escalation when its severity rises or
 * when it first looks like it may have worked (SPEC §11: "did it succeed").
 */
export function alertKind(
  isNew: boolean,
  severity: AlertSeverity,
  notified: AlertSeverity | undefined,
  escalated: boolean,
  successNews = false,
): "new" | "escalated" | null {
  if (isNew || notified === undefined) return RANK[severity] >= RANK.medium ? "new" : null;
  if (!escalated && (RANK[severity] > RANK[notified] || successNews)) return "escalated";
  return null;
}
