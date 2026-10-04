import type { Incident } from "@soc/db";

/** What the dashboard gets for an incident. The detector snapshot stays server-side. */
export function incidentDto(i: Incident, domain?: string) {
  return {
    id: i.id,
    siteId: i.siteId,
    domain,
    status: i.status,
    severity: i.severity,
    riskScore: i.riskScore,
    title: i.title,
    attackerKey: i.attackerKey,
    firstSeen: i.firstSeen,
    lastSeen: i.lastSeen,
    eventCount: i.eventCount,
    techniques: i.techniques,
    summarySimple: i.summarySimple,
    summaryExpert: i.summaryExpert,
    aiSummary: i.aiSummary,
    actions: i.actions,
    possibleSuccess: Boolean((i.snapshot as { possibleSuccess?: boolean }).possibleSuccess),
  };
}
