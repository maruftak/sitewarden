import { Link } from "@tanstack/react-router";
import { formatCount, timeAgo } from "../lib/format.ts";
import { STATUS_LABEL, type Incident } from "../lib/security.ts";
import { EmptyState } from "./Panel.tsx";
import { SeverityBadge } from "./SeverityBadge.tsx";

/** Highest risk first; one line of plain English each (SPEC §10). */
export function IncidentList({
  orgId,
  incidents,
  showSite,
  empty,
}: {
  orgId: string;
  incidents: Incident[];
  showSite?: boolean;
  empty: { title: string; body: string };
}) {
  if (incidents.length === 0) return <EmptyState title={empty.title}>{empty.body}</EmptyState>;
  return (
    <ul className="flex flex-col gap-2">
      {incidents.map((i) => (
        <li key={i.id}>
          <Link
            to="/o/$orgId/sites/$siteId/incidents/$incidentId"
            params={{ orgId, siteId: i.siteId, incidentId: i.id }}
            className="flex flex-col gap-2 rounded-2xl bg-paper-raised p-4 shadow-raised ring-1 ring-rule transition-shadow hover:ring-ink-faint focus-visible:outline-2 focus-visible:outline-focus sm:flex-row sm:items-start sm:gap-4"
          >
            <SeverityBadge severity={i.severity} score={i.riskScore} />
            <span className="flex min-w-0 flex-1 flex-col gap-1">
              <span className="font-medium break-words">{i.title}</span>
              <span className="text-sm text-ink-soft">{i.summarySimple}</span>
              <span className="text-xs text-ink-soft">
                {showSite && i.domain ? `${i.domain} · ` : ""}
                {formatCount(i.eventCount)} events · last {timeAgo(i.lastSeen)} ·{" "}
                {STATUS_LABEL[i.status]}
                {i.possibleSuccess ? " · may have worked" : ""}
              </span>
            </span>
          </Link>
        </li>
      ))}
    </ul>
  );
}
