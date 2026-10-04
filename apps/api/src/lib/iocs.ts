import { toCsv } from "@soc/shared";

/** The parts of a stored event an indicator can come from. */
export interface EventLike {
  ts: number;
  ip: string | null;
  asn: number | null;
  userAgent: string | null;
  path: string | null;
  ruleIds: string[];
}

export type IndicatorType = "ip" | "asn" | "user_agent" | "path";

export interface Indicator {
  type: IndicatorType;
  value: string;
  firstSeen: number;
  lastSeen: number;
  count: number;
  rules: string[];
}

/**
 * Indicators of compromise from an incident's events, for blocklists and
 * other tools (SPEC §11). Paths count only when a rule fired on them, so a
 * site's ordinary pages aren't exported as "malicious".
 */
export function indicatorsFrom(events: readonly EventLike[]): Indicator[] {
  const found = new Map<string, Indicator>();
  const add = (type: IndicatorType, value: string | null | undefined, e: EventLike) => {
    if (!value) return;
    const key = `${type}\u0000${value}`;
    const hit = found.get(key);
    if (!hit) {
      found.set(key, {
        type,
        value,
        firstSeen: e.ts,
        lastSeen: e.ts,
        count: 1,
        rules: [...new Set(e.ruleIds)],
      });
      return;
    }
    found.set(key, {
      ...hit,
      firstSeen: Math.min(hit.firstSeen, e.ts),
      lastSeen: Math.max(hit.lastSeen, e.ts),
      count: hit.count + 1,
      rules: [...new Set([...hit.rules, ...e.ruleIds])],
    });
  };
  for (const e of events) {
    add("ip", e.ip, e);
    add("asn", e.asn ? `AS${e.asn}` : null, e);
    add("user_agent", e.userAgent, e);
    if (e.ruleIds.length) add("path", e.path, e);
  }
  const order: Record<IndicatorType, number> = { ip: 0, asn: 1, user_agent: 2, path: 3 };
  return [...found.values()].sort(
    (a, b) => order[a.type] - order[b.type] || b.count - a.count || a.value.localeCompare(b.value),
  );
}

export function indicatorsCsv(incidentId: string, list: readonly Indicator[]): string {
  return toCsv(
    ["type", "value", "first_seen", "last_seen", "count", "rules", "incident_id"],
    list.map((i) => [
      i.type,
      i.value,
      new Date(i.firstSeen).toISOString(),
      new Date(i.lastSeen).toISOString(),
      i.count,
      i.rules.join(" "),
      incidentId,
    ]),
  );
}
